from collections import Counter
from difflib import SequenceMatcher
import json
import re
from dotenv import load_dotenv
from adaption import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    Adaption,
    AuthenticationError,
    RateLimitError,
    Timeout,
)

load_dotenv()

client = Adaption()
_INTEL_TIMEOUT = Timeout(connect=5.0, read=105.0, write=15.0, pool=15.0)

VALID_CATEGORIES = (
    "Payment & Billing",
    "Order & Delivery",
    "Product Issues",
    "Returns & Refunds",
    "Account & Subscription",
    "Technical Support",
    "Service Quality",
    "General Enquiry",
)
CATEGORY_MAP = {name.lower(): name for name in VALID_CATEGORIES}

LEGACY_CATEGORY_ALIASES = {
    "payment": "Payment & Billing",
    "delivery": "Order & Delivery",
    "product": "Product Issues",
    "service": "Service Quality",
    "general": "General Enquiry",
}

DEPARTMENT_ROUTING = {
    "Payment & Billing": "Finance & Payments",
    "Order & Delivery": "Order Management",
    "Product Issues": "Product Support",
    "Returns & Refunds": "Returns Department",
    "Account & Subscription": "Account Support",
    "Technical Support": "Technical Team",
    "Service Quality": "Customer Experience",
    "General Enquiry": "General Support",
}

ALLOWED_DEPARTMENTS = tuple(DEPARTMENT_ROUTING.values())

CATEGORY_KEYWORDS = {
    "Returns & Refunds": [
        "refund", "return", "returning", "money back", "exchange", "reimburse"
    ],
    "Payment & Billing": [
        "payment", "paid", "money", "transaction", "charged",
        "billing", "invoice", "card", "overcharged", "double charged"
    ],
    "Order & Delivery": [
        "delivery", "delivered", "shipping", "order", "parcel",
        "late", "shipment", "courier", "tracking"
    ],
    "Product Issues": [
        "product", "damaged", "defective", "broken", "quality", "faulty", "cracked"
    ],
    "Account & Subscription": [
        "account", "login", "password", "subscription", "cancel plan",
        "profile", "membership", "sign in"
    ],
    "Technical Support": [
        "bug", "error", "crash", "app", "website", "technical",
        "server", "not loading", "glitch"
    ],
    "Service Quality": [
        "staff", "service", "support", "rude", "employee",
        "behaviour", "behavior", "agent", "representative"
    ],
}


def _canonicalize_category(category):
    """Map legacy or canonical category strings to a canonical category name."""

    normalized = (category or "").strip().lower()
    if normalized in LEGACY_CATEGORY_ALIASES:
        return LEGACY_CATEGORY_ALIASES[normalized]
    if normalized in CATEGORY_MAP:
        return CATEGORY_MAP[normalized]
    return "General Enquiry"


def recommend_department(category):
    """Recommend the support department for a complaint category."""

    canonical = _canonicalize_category(category)
    return DEPARTMENT_ROUTING.get(canonical, "General Support")


_SIMILARITY_STOPWORDS = frozenset({
    "i", "me", "my", "we", "our", "you", "your", "it", "its", "this", "that",
    "a", "an", "the", "is", "am", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "to", "for", "of", "in", "on",
    "at", "by", "with", "from", "and", "or", "but", "so", "very", "just",
    "really", "please", "hi", "hello", "hey", "dear", "thanks", "thank",
})


def _meaningful_tokens(text):
    tokens = re.findall(r"[a-z0-9']+", (text or "").lower())
    return {t for t in tokens if len(t) >= 2 and t not in _SIMILARITY_STOPWORDS}


def _compute_local_similarity(new_complaint, new_category, new_customer, candidate):
    """Compute a deterministic lexical + category + customer similarity score (0.0 to 1.0)."""
    norm_new = re.sub(r"\s+", " ", (new_complaint or "").strip().lower())
    cand_text = candidate.get("complaint") or candidate.get("summary") or ""
    norm_cand = re.sub(r"\s+", " ", cand_text.strip().lower())

    if not norm_new or not norm_cand:
        return 0.0, 0.0, False, False

    if norm_new == norm_cand:
        return 1.0, 1.0, True, True

    tokens_a = _meaningful_tokens(norm_new)
    tokens_b = _meaningful_tokens(norm_cand)
    union = tokens_a | tokens_b
    jaccard = (len(tokens_a & tokens_b) / len(union)) if union else 0.0
    seq_ratio = SequenceMatcher(None, norm_new, norm_cand).ratio()
    text_sim = max(0.60 * jaccard + 0.40 * seq_ratio, min(1.0, 0.85 * jaccard))

    same_category = _canonicalize_category(new_category) == _canonicalize_category(
        candidate.get("category")
    )
    same_customer = (
        bool((new_customer or "").strip())
        and (new_customer or "").strip().lower()
        == (candidate.get("customer_name") or "").strip().lower()
    )

    bonus = 0.0
    if text_sim >= 0.15:
        if same_category:
            bonus += 0.12
        if same_customer:
            bonus += 0.08

    combined = min(1.0, text_sim + bonus)
    return combined, text_sim, same_category, same_customer


def _parse_duplicate_ai_response(raw_text, valid_ids):
    """Parse batched JSON similarity scores returned by the AI model."""
    if not raw_text:
        return {}

    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()

    try:
        payload = json.loads(cleaned)
    except Exception:
        match = re.search(r"\[.*\]", cleaned, flags=re.DOTALL)
        if not match:
            return {}
        try:
            payload = json.loads(match.group(0))
        except Exception:
            return {}

    if not isinstance(payload, list):
        return {}

    parsed = {}
    for item in payload:
        if not isinstance(item, dict):
            continue
        try:
            tid = int(item.get("id"))
            score = float(item.get("score"))
        except (TypeError, ValueError):
            continue
        if tid not in valid_ids:
            continue
        norm_score = max(0.0, min(1.0, score / 100.0 if score > 1.0 else score))
        reason = str(item.get("reason") or "").strip()
        if len(reason) > 160:
            reason = reason[:157].rsplit(" ", 1)[0] + "..."
        parsed[tid] = (norm_score, reason)
    return parsed


def detect_duplicate_complaints(
    complaint,
    category,
    customer_name,
    candidates,
    threshold=0.55,
    max_results=3,
):
    """
    Detect unresolved tickets semantically similar to a new complaint.
    Uses local similarity pre-filtering and at most one batched AI semantic check.
    """
    clean_complaint = (complaint or "").strip()
    if not clean_complaint or not candidates:
        return []

    scored_candidates = []
    for cand in candidates:
        local_score, text_sim, same_cat, same_cust = _compute_local_similarity(
            clean_complaint, category, customer_name, cand
        )
        scored_candidates.append({
            "cand": cand,
            "local_score": local_score,
            "text_sim": text_sim,
            "same_cat": same_cat,
            "same_cust": same_cust,
        })

    scored_candidates.sort(key=lambda item: item["local_score"], reverse=True)

    # Skip external AI call if we already have an exact/near-exact local match
    has_strong_local = any(item["local_score"] >= 0.90 for item in scored_candidates)
    ai_scores = {}

    if not has_strong_local:
        shortlist = [
            item for item in scored_candidates
            if item["text_sim"] >= 0.12 or (item["same_cat"] and item["same_cust"])
        ][:5]

        if shortlist:
            cand_lines = []
            valid_ids = set()
            for item in shortlist:
                c = item["cand"]
                cid = int(c["id"])
                valid_ids.add(cid)
                cand_text = (c.get("complaint") or c.get("summary") or "").strip()
                if len(cand_text) > 220:
                    cand_text = cand_text[:217] + "..."
                cand_lines.append(
                    f'- id={cid} | customer="{c.get("customer_name", "")}" | '
                    f'category="{c.get("category", "")}" | status="{c.get("status", "")}" | '
                    f'complaint="{cand_text}"'
                )

            try:
                response = client.responses.create(
                    model="qwen3.5-397b",
                    instructions="""
                    You compare a new customer support complaint against existing unresolved tickets
                    to detect potential duplicates.

                    Consider:
                    1. Semantic meaning of the underlying issue (not just identical wording).
                    2. Complaint category match.
                    3. Customer details (same customer increases duplicate likelihood for the same issue).

                    Score each candidate from 0 to 100 (0 = completely unrelated, 100 = same underlying issue).
                    Respond ONLY with a JSON array matching:
                    [{"id": <ticket_id>, "score": <0-100>, "reason": "<short 1-sentence reason>"}]
                    """,
                    input=(
                        f'New complaint: "{clean_complaint}"\n'
                        f'Category: "{category}" | Customer: "{customer_name}"\n\n'
                        f"Existing unresolved tickets:\n" + "\n".join(cand_lines)
                    ),
                )
                ai_scores = _parse_duplicate_ai_response(
                    getattr(response, "output_text", None), valid_ids
                )
            except Exception as e:
                print(f"AI duplicate check failed ({type(e).__name__}); using local similarity fallback.")

    matches = []
    for item in scored_candidates:
        c = item["cand"]
        cid = int(c["id"])
        local_score = item["local_score"]

        if cid in ai_scores:
            ai_score, ai_reason = ai_scores[cid]
            final_score = max(0.75 * ai_score + 0.25 * local_score, local_score if local_score >= 0.85 else 0.0)
            reason = ai_reason or "Semantically similar to an existing unresolved ticket."
        else:
            final_score = local_score
            if local_score >= 0.90:
                reason = "Matches an existing unresolved complaint."
            elif item["same_cat"] and item["same_cust"]:
                reason = "Similar wording in the same category for this customer."
            else:
                reason = "Similar issue details to an existing unresolved ticket."

        if final_score >= threshold:
            matches.append({
                "id": cid,
                "customer_name": c.get("customer_name", ""),
                "summary": c.get("summary") or c.get("complaint") or "",
                "category": c.get("category", "General Enquiry"),
                "status": c.get("status", "Open"),
                "similarity": round(final_score, 4),
                "similarity_pct": int(round(final_score * 100)),
                "reason": reason,
            })

    matches.sort(key=lambda m: (m["similarity"], m["id"]), reverse=True)
    return matches[:max_results]


def classify_category_fallback(complaint):
    """Rule-based category fallback using word-boundary keyword matching."""

    text = (complaint or "").strip().lower()
    if not text:
        return "General Enquiry"

    for name, keywords in CATEGORY_KEYWORDS.items():
        if any(re.search(rf"\b{re.escape(word)}\b", text) for word in keywords):
            return name

    return "General Enquiry"


def parse_category_response(raw_text):
    """Normalize and validate an AI category response against VALID_CATEGORIES."""

    if not raw_text:
        return None

    cleaned = raw_text.strip().strip(" .,:;!?'\"`")
    lower_cleaned = cleaned.lower()
    if lower_cleaned in CATEGORY_MAP:
        return CATEGORY_MAP[lower_cleaned]
    if lower_cleaned in LEGACY_CATEGORY_ALIASES:
        return LEGACY_CATEGORY_ALIASES[lower_cleaned]

    pattern = "|".join(re.escape(cat.lower()) for cat in VALID_CATEGORIES)
    matches = re.findall(rf"\b({pattern})\b", lower_cleaned)
    unique_matches = list(dict.fromkeys(matches))
    if len(unique_matches) == 1:
        return CATEGORY_MAP[unique_matches[0]]

    return None


def classify_category(complaint):
    """Classify a complaint into one of VALID_CATEGORIES using AI with rule fallback."""

    try:
        response = client.responses.create(
            model="qwen3.5-397b",
            instructions="""
            You are a complaint classification engine for ResolveAI.

            Classify the customer complaint into exactly ONE of these categories:
            - Payment & Billing: charges, double billing, failed transactions, invoices, pricing, or payment errors.
            - Order & Delivery: shipping delays, missing or lost parcels, tracking issues, wrong delivery address, or undelivered orders.
            - Product Issues: damaged, defective, broken, faulty, poor quality, or incorrect items received.
            - Returns & Refunds: return requests, refund status, exchanges, or reimbursement requests.
            - Account & Subscription: login issues, password resets, account access, membership, or subscription billing plans.
            - Technical Support: app/website bugs, crashes, error messages, API/system outages, or technical malfunctions.
            - Service Quality: customer support experience, rude/unhelpful staff, communication issues, or poor employee behaviour.
            - General Enquiry: general questions, feedback, suggestions, or issues that do not fit the categories above.

            If multiple issues appear, choose the single primary root issue the customer is reporting.
            Respond with ONLY the exact category name from the list above and nothing else.
            """,
            input=f"Customer complaint: {complaint.strip()}"
        )

        parsed = parse_category_response(getattr(response, "output_text", None))
        if parsed is not None:
            return parsed

        print("AI category classification returned unexpected output:", getattr(response, "output_text", None))
    except Exception as e:
        print("AI category classification failed:", e)

    return classify_category_fallback(complaint)


VALID_PRIORITIES = ("Critical", "High", "Medium", "Low")
PRIORITY_MAP = {name.lower(): name for name in VALID_PRIORITIES}


def detect_priority_fallback(complaint):
    """Rule-based priority fallback with factual explanation using word boundaries."""

    text = (complaint or "").strip().lower()
    if not text:
        return "Medium", "Default priority assigned because complaint text was empty."

    critical_terms = [
        "safety", "hazard", "fire", "spark", "sparking", "smoke",
        "overheat", "overheating", "burn", "shock", "injury", "injured",
        "toxic", "unsafe", "data breach", "hacked", "compromised",
        "outage", "system down", "completely down",
    ]
    high_terms = [
        "fraud", "stolen", "unauthorized", "charged twice", "paid twice",
        "payment twice", "double charged", "not received", "not delivered",
        "never arrived", "repeatedly", "keeps failing", "multiple times",
    ]
    low_terms = [
        "suggestion", "feedback", "minor", "just asking",
        "question", "wondering", "enquiry", "inquiry", "store hours", "how do i",
    ]

    if any(re.search(rf"\b{re.escape(term)}\b", text) for term in critical_terms):
        return (
            "Critical",
            "Mentions a safety concern, security compromise, or severe service disruption.",
        )
    if any(re.search(rf"\b{re.escape(term)}\b", text) for term in high_terms):
        return (
            "High",
            "Indicates financial loss, repeated failures, or major customer impact.",
        )
    if any(re.search(rf"\b{re.escape(term)}\b", text) for term in low_terms):
        return (
            "Low",
            "Appears to be a general enquiry, feedback, or minor non-urgent request.",
        )
    return "Medium", "Standard customer complaint requiring normal attention."


def parse_priority_response(raw_text):
    """Parse and validate structured JSON priority output from the AI model."""

    if not raw_text:
        return None

    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()

    try:
        payload = json.loads(cleaned)
    except Exception:
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            return None
        try:
            payload = json.loads(match.group(0))
        except Exception:
            return None

    if not isinstance(payload, dict):
        return None

    raw_priority = str(payload.get("priority") or "").strip().lower()
    if raw_priority not in PRIORITY_MAP:
        return None

    reason = str(payload.get("reason") or "").strip()
    if not reason:
        reason = f"Assigned {PRIORITY_MAP[raw_priority]} priority based on complaint context."
    elif len(reason) > 220:
        reason = reason[:217].rsplit(" ", 1)[0] + "..."

    return PRIORITY_MAP[raw_priority], reason


def detect_priority(complaint, category):
    """Assess complaint priority and explanation using AI with rule-based fallback."""

    try:
        response = client.responses.create(
            model="qwen3.5-397b",
            instructions="""
            You are a triage priority assessment engine for ResolveAI.

            Evaluate the FULL complaint context (urgency, customer impact, and business/safety risk)
            and assign exactly ONE priority level:
            - Critical: Safety concerns, serious service disruptions, security compromises, or urgent high-impact issues.
            - High: Significant financial loss (e.g., double charge, unauthorized billing), repeated failures, or major customer impact (e.g., paid order missing/undelivered).
            - Medium: Normal complaints that require attention (e.g., single delay, damaged non-hazardous item, standard service dissatisfaction).
            - Low: General enquiries, minor issues, feedback, and non-urgent requests.

            Strict rules:
            1. Do NOT mark a complaint as Critical merely because the customer sounds angry, frustrated, or says "urgent"/"ASAP" unless an actual safety risk, severe service outage, or high-impact crisis is stated.
            2. Do NOT invent urgency, financial impact, or safety hazards that are not present in the complaint.
            3. Provide a short, factual 1-sentence explanation grounded strictly in the complaint text.
            4. Respond with ONLY valid JSON in this exact schema:
               {"priority": "Critical|High|Medium|Low", "reason": "<short factual explanation>"}
            """,
            input=f"Category: {category}\nCustomer complaint: {complaint.strip()}"
        )

        parsed = parse_priority_response(getattr(response, "output_text", None))
        if parsed is not None:
            return parsed

        print("AI priority detection returned unexpected output:", getattr(response, "output_text", None))
    except Exception as e:
        print("AI priority detection failed:", e)

    return detect_priority_fallback(complaint)

_FALLBACK_NEXT_STEPS = {
    "Payment & Billing": (
        "If available, sharing your transaction reference or payment date can help our "
        "Finance & Payments team verify the billing details."
    ),
    "Order & Delivery": (
        "If you have an order reference handy, sharing it can help our "
        "Order Management team look into the delivery status."
    ),
    "Product Issues": (
        "Sharing the item details and any photos of the damage or defect would help our "
        "Product Support team review the condition and guide next steps."
    ),
    "Returns & Refunds": (
        "Sharing your order reference and return details can help our "
        "Returns Department review the available options for your request."
    ),
    "Account & Subscription": (
        "Sharing your account identifier or any error message you encountered can help our "
        "Account Support team check your access or subscription settings."
    ),
    "Technical Support": (
        "Sharing the device, browser, or exact error message you saw can help our "
        "Technical Team pinpoint what went wrong."
    ),
    "Service Quality": (
        "Any details about when the interaction took place and what occurred would help our "
        "Customer Experience team review your feedback thoroughly."
    ),
    "General Enquiry": (
        "If there are any extra details you would like to add, sharing them can help our "
        "General Support team assist you accurately."
    ),
}


def generate_ai_reply_fallback(category, priority, sentiment, summary=None, department=None):
    """Build a concise, context-aware fallback reply when the AI API is unavailable."""

    norm_cat = (category or "").strip().lower()
    if norm_cat in LEGACY_CATEGORY_ALIASES:
        canonical_cat = LEGACY_CATEGORY_ALIASES[norm_cat]
    elif norm_cat in CATEGORY_MAP:
        canonical_cat = CATEGORY_MAP[norm_cat]
    else:
        canonical_cat = "General Enquiry"

    if sentiment == "Negative" or priority in ("Critical", "High"):
        opening = (
            "Thank you for bringing this to our attention, and we sincerely understand "
            "how frustrating this experience has been."
        )
    elif sentiment == "Positive":
        opening = "Thank you for reaching out and sharing your note with us."
    else:
        opening = "Thank you for contacting us regarding your request."

    next_step = _FALLBACK_NEXT_STEPS.get(
        canonical_cat, _FALLBACK_NEXT_STEPS["General Enquiry"]
    )

    if summary and len(summary.strip()) >= 10 and canonical_cat != "General Enquiry":
        acknowledgement = (
            f"We want to make sure your {canonical_cat.lower()} concern is reviewed carefully."
        )
    else:
        acknowledgement = "We want to make sure your request is reviewed carefully."

    return f"{opening} {acknowledgement} {next_step} We appreciate your patience."


def generate_ai_reply(complaint, category, priority, sentiment, summary=None, department=None):
    """Generate a personalized, policy-safe customer support reply using AI with fallback."""

    summary_line = (summary or complaint or "").strip()
    dept_line = department or recommend_department(category)

    try:
        response = client.responses.create(
            model="qwen3.5-397b",

            instructions="""
            You are ResolveAI, a professional customer support assistant.

            Write a personalized, empathetic, natural customer-facing reply grounded in the customer's actual complaint.

            Guidelines:
            1. Address the customer's specific issue directly; avoid generic or repetitive boilerplate phrasing.
            2. Acknowledge frustration sincerely and calmly when Sentiment is Negative or Priority is Critical/High.
            3. Use Category, Priority, Sentiment, Summary, and Department context to suggest helpful, relevant next steps (e.g., sharing an order/transaction reference, photos, or error details if applicable).
            4. Keep the reply concise and under 120 words.
            5. Return ONLY the customer-facing reply text.

            Strict factual & policy rules:
            6. Never invent or claim refunds, replacements, shipments, delivery dates, tracking details, or company policies.
            7. Never claim an issue has been resolved or that an action/investigation has already been completed or started.
            8. Describe any proposed actions only as suggestions or upcoming review steps.
            9. Never promise a specific response time or guarantee outbound contact, and do not invent communication channels (such as phone or email).
            """,

            input=f"""
            Customer complaint: {complaint}

            Summary: {summary_line}
            Category: {category}
            Assigned Department: {dept_line}
            Priority: {priority}
            Sentiment: {sentiment}
            """
        )

        reply_text = (getattr(response, "output_text", None) or "").strip()
        if reply_text:
            return reply_text

        print("AI reply generation returned empty output; using fallback.")
    except Exception as e:
        print(f"AI reply generation failed ({type(e).__name__}); using fallback.")

    return generate_ai_reply_fallback(
        category,
        priority,
        sentiment,
        summary=summary,
        department=department,
    )


_FALLBACK_RESOLUTIONS = {
    "Payment & Billing": {
        "recommended_next_action": "Verify the customer's transaction ledger and check for duplicate or pending authorizations before replying.",
        "suggestions": [
            {
                "action": "Cross-check transaction IDs and billing timestamps",
                "explanation": "Confirms whether multiple charges settled or one is a temporary authorization hold.",
            },
            {
                "action": "Request payment confirmation or masked receipt details if missing",
                "explanation": "Helps Finance & Payments locate the exact charge without guessing account records.",
            },
            {
                "action": "Escalate verified duplicate charges to Finance & Payments for manual review",
                "explanation": "Ensures any billing adjustment or refund eligibility is handled by authorized billing staff.",
            },
        ],
    },
    "Order & Delivery": {
        "recommended_next_action": "Look up the order fulfillment and carrier dispatch logs using the customer's order reference.",
        "suggestions": [
            {
                "action": "Check internal warehouse dispatch and carrier scan history",
                "explanation": "Identifies whether the shipment is delayed in transit, misrouted, or unshipped.",
            },
            {
                "action": "Confirm the shipping address and contact details on the order",
                "explanation": "Rules out address mismatches or failed delivery attempts.",
            },
            {
                "action": "Coordinate with Order Management before promising any delivery timeline",
                "explanation": "Prevents sharing unverified delivery dates while the carrier status is investigated.",
            },
        ],
    },
    "Product Issues": {
        "recommended_next_action": "Review the reported defect details and request clear photos or item identifiers if not yet attached.",
        "suggestions": [
            {
                "action": "Inspect photos and batch/SKU details of the reported item",
                "explanation": "Helps Product Support confirm physical damage, defect patterns, or wrong-item fulfillment.",
            },
            {
                "action": "Check if similar defects were reported for the same product batch",
                "explanation": "Surfaces broader quality issues that may require Product Support escalation.",
            },
            {
                "action": "Prepare eligible replacement or return options per verified warranty status",
                "explanation": "Ensures next steps align with actual inspection findings rather than assumptions.",
            },
        ],
    },
    "Returns & Refunds": {
        "recommended_next_action": "Verify the order status, return item condition, and applicable return-window records.",
        "suggestions": [
            {
                "action": "Confirm order eligibility and any existing return tracking records",
                "explanation": "Avoids duplicate return requests and clarifies where the request stands.",
            },
            {
                "action": "Verify refund processing status in the payment gateway if an item was returned",
                "explanation": "Identifies whether a return has been received and queued for review.",
            },
            {
                "action": "Route disputed or overdue return cases to Returns Department lead",
                "explanation": "Enables authorized staff review without promising an unapproved refund.",
            },
        ],
    },
    "Account & Subscription": {
        "recommended_next_action": "Audit the account status, login activity logs, and active subscription state.",
        "suggestions": [
            {
                "action": "Check account lockouts, verification flags, or recent login errors",
                "explanation": "Pinpoints access blockers without exposing sensitive credentials.",
            },
            {
                "action": "Verify subscription plan tier and renewal/cancellation timestamps",
                "explanation": "Clarifies billing cycle alignment before making account adjustments.",
            },
            {
                "action": "Escalate suspected unauthorized access or account compromise immediately",
                "explanation": "Protects account security through authorized Account Support intervention.",
            },
        ],
    },
    "Technical Support": {
        "recommended_next_action": "Collect reproduction steps, app/browser version, and check backend error logs for the reported failure.",
        "suggestions": [
            {
                "action": "Check server/application logs for matching error codes or outage alerts",
                "explanation": "Determines if the failure is an isolated client issue or a wider service disruption.",
            },
            {
                "action": "Request device, OS/browser details, and screenshots of the error",
                "explanation": "Gives Technical Team reproducible context to isolate the bug.",
            },
            {
                "action": "Escalate blocking crashes or widespread disruptions to on-call engineering",
                "explanation": "Accelerates mitigation when core functionality is unavailable.",
            },
        ],
    },
    "Service Quality": {
        "recommended_next_action": "Review the interaction transcript or agent notes associated with the customer's complaint.",
        "suggestions": [
            {
                "action": "Audit the prior support thread or call log for service gaps",
                "explanation": "Provides objective context before addressing staff conduct or communication issues.",
            },
            {
                "action": "Have a Customer Experience lead review and follow up directly on the unresolved issue",
                "explanation": "Restores trust when a customer reports poor or unhelpful treatment.",
            },
            {
                "action": "Log coaching or process feedback internally after resolving the customer's issue",
                "explanation": "Prevents recurring service quality complaints without blaming the customer.",
            },
        ],
    },
    "General Enquiry": {
        "recommended_next_action": "Clarify any missing request details and provide verified factual information.",
        "suggestions": [
            {
                "action": "Review the customer's question against verified knowledge base documentation",
                "explanation": "Ensures accurate guidance without inventing unconfirmed policies.",
            },
            {
                "action": "Ask targeted clarifying questions if the request spans multiple topics",
                "explanation": "Avoids misrouting the ticket before key details are confirmed.",
            },
            {
                "action": "Reassign to a specialist department if specific billing, order, or technical issues emerge",
                "explanation": "Gets the inquiry to the right team promptly.",
            },
        ],
    },
}


def generate_resolution_recommendations_fallback(
    category,
    priority,
    sentiment,
    summary=None,
    department=None,
):
    """Return structured fallback resolution recommendations when AI API is unavailable."""
    canonical = _canonicalize_category(category)
    template = _FALLBACK_RESOLUTIONS.get(
        canonical, _FALLBACK_RESOLUTIONS["General Enquiry"]
    )

    escalation_required = priority in ("Critical", "High")
    if priority == "Critical":
        escalation_reason = (
            "Critical priority indicates a potential safety concern, severe disruption, or urgent high-impact risk requiring immediate human escalation."
        )
    elif priority == "High":
        escalation_reason = (
            "High priority indicates significant financial impact, repeated failure, or major customer impact requiring senior review."
        )
    else:
        escalation_reason = ""

    return {
        "recommended_next_action": template["recommended_next_action"],
        "escalation_required": escalation_required,
        "escalation_reason": escalation_reason,
        "suggestions": list(template["suggestions"]),
    }


def parse_resolution_recommendations(raw_text):
    """Parse and validate structured JSON resolution recommendations from the AI model."""
    if not raw_text:
        return None

    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()

    try:
        payload = json.loads(cleaned)
    except Exception:
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            return None
        try:
            payload = json.loads(match.group(0))
        except Exception:
            return None

    if not isinstance(payload, dict):
        return None

    raw_suggestions = payload.get("suggestions")
    if not isinstance(raw_suggestions, list):
        return None

    suggestions = []
    for item in raw_suggestions[:3]:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").strip()
        explanation = str(item.get("explanation") or "").strip()
        if action and explanation:
            suggestions.append({
                "action": action[:220],
                "explanation": explanation[:260],
            })

    if len(suggestions) < 2:
        return None

    next_action = str(payload.get("recommended_next_action") or "").strip()
    if not next_action:
        next_action = suggestions[0]["action"]

    esc_req = bool(payload.get("escalation_required", False))
    esc_reason = str(payload.get("escalation_reason") or "").strip()[:260]
    if esc_req and not esc_reason:
        esc_reason = "Human review or specialist escalation is recommended based on complaint severity."

    return {
        "recommended_next_action": next_action[:260],
        "escalation_required": esc_req,
        "escalation_reason": esc_reason if esc_req else "",
        "suggestions": suggestions,
    }


def generate_resolution_recommendations(
    complaint,
    category,
    priority,
    sentiment,
    summary=None,
    department=None,
):
    """Generate 2-3 AI-assisted internal resolution recommendations for support staff."""
    summary_line = (summary or complaint or "").strip()
    dept_line = department or recommend_department(category)

    try:
        response = client.responses.create(
            model="qwen3.5-397b",
            instructions="""
            You are an internal support operations advisor for ResolveAI.

            Analyze the customer complaint, category, priority, sentiment, and summary,
            and provide practical internal resolution recommendations for a human support agent.

            Requirements:
            1. Provide 2 to 3 concrete, relevant resolution suggestions with a short explanation for each.
            2. Recommend the single most appropriate immediate next action.
            3. Set "escalation_required": true when human intervention or senior/specialist escalation is necessary (e.g., safety hazards, security/fraud, repeated failures, Critical/High impact), otherwise false.
            4. Never invent company policies, refund approvals, delivery dates, tracking numbers, or completed actions.
            5. Never suggest automatically closing or resolving the ticket without agent verification.
            6. Respond ONLY with valid JSON matching this exact schema:
               {
                 "recommended_next_action": "<one concise recommended next step>",
                 "escalation_required": true | false,
                 "escalation_reason": "<short reason if true, else empty string>",
                 "suggestions": [
                   {"action": "<concise step>", "explanation": "<short reason why>"}
                 ]
               }
            """,
            input=(
                f"Complaint: {complaint.strip()}\n"
                f"Summary: {summary_line}\n"
                f"Category: {category}\n"
                f"Assigned Department: {dept_line}\n"
                f"Priority: {priority}\n"
                f"Sentiment: {sentiment}"
            ),
        )

        parsed = parse_resolution_recommendations(getattr(response, "output_text", None))
        if parsed is not None:
            return parsed

        print("AI resolution recommendations returned unexpected output; using fallback.")
    except Exception as e:
        print(f"AI resolution recommendations failed ({type(e).__name__}); using fallback.")

    return generate_resolution_recommendations_fallback(
        category,
        priority,
        sentiment,
        summary=summary,
        department=department,
    )

    
def analyze_complaint(complaint, precomputed_category=None):
    """
    Analyze a customer complaint and return structured data for ticket creation.
    """

    text = complaint.strip().lower()

    if not text:
        raise ValueError("Complaint cannot be empty.")

    # 1. Category classification (AI with rule-based fallback)
    if precomputed_category and precomputed_category in VALID_CATEGORIES:
        category = precomputed_category
    else:
        category = classify_category(complaint.strip())

    # 2. Priority detection (AI context analysis with rule-based fallback)
    priority, priority_reason = detect_priority(complaint.strip(), category)

    
    # 3. Sentiment detection

    negative_words = [
    "angry",
    "worst",
    "disappointed",
    "terrible",
    "frustrated",
    "problem",
    "bad",
    "unhappy",
    "poor",
    "not delivered",
    "not received",
    "paid twice",
    "charged twice",
    "double charged",
    "never arrived",
    "did not arrive",
    "didn't arrive",
    "not working",
    "unacceptable",
    "missing",
    "delayed",
    "delay",
    "damaged",
    "defective",
    "broken",
    "faulty",
    ]

    positive_words = [
    "good",
    "great",
    "excellent",
    "happy",
    "thank",
    "appreciate",
    "satisfied",
    "wonderful",
    "helpful"
    ]

    if any(word in text for word in negative_words):
        sentiment = "Negative"
    elif any(word in text for word in positive_words):
        sentiment = "Positive"
    else:
        sentiment = "Neutral"


    # 4. Basic complaint summary
    summary = complaint.strip()

    if len(summary) > 120:
        summary = summary[:117].rsplit(" ", 1)[0] + "..."

    # 5. Department routing
    department = recommend_department(category)

    # 6. AI-generated customer reply
    reply = generate_ai_reply(
        complaint,
        category,
        priority,
        sentiment,
        summary=summary,
        department=department,
    )

    # 7. AI-generated internal resolution recommendations
    resolution_recs = generate_resolution_recommendations(
        complaint,
        category,
        priority,
        sentiment,
        summary=summary,
        department=department,
    )

    return {
        "category": category,
        "department": department,
        "priority": priority,
        "priority_reason": priority_reason,
        "sentiment": sentiment,
        "summary": summary,
        "reply": reply,
        "resolution_recommendations": json.dumps(resolution_recs),
    }


# ==========================================
# COMPLAINT INTELLIGENCE (PATTERN DETECTION, RCA & IMPACT)
# ==========================================

_CLUSTER_GENERIC_WORDS = frozenset({
    "order", "orders", "item", "items", "product", "products",
    "service", "services", "issue", "issues", "problem", "problems",
    "complaint", "complaints", "ticket", "tickets", "support",
    "help", "company", "customer", "customers", "still", "now",
    "not", "no", "never", "been", "really", "extremely", "very",
    "got", "get", "getting",
})

_PRIORITY_ORDER = ("Critical", "High", "Medium", "Low")
_SENTIMENT_ORDER = ("Negative", "Neutral", "Positive")


def _cluster_specific_tokens(text):
    """Extract specific symptom/topic tokens, ignoring generic support nouns."""
    return {t for t in _meaningful_tokens(text) if t not in _CLUSTER_GENERIC_WORDS}


def _unique_customer_key(ticket):
    cid = ticket.get("customer_id")
    if cid is not None and str(cid).strip() != "":
        return f"id:{cid}"
    name = (ticket.get("customer_name") or "").strip().lower()
    if name:
        return f"name:{name}"
    return f"ticket:{ticket.get('id')}"


def compute_cluster_business_impact(cluster_tickets, total_tickets):
    """Compute verified business impact statistics strictly from ticket records."""
    count = len(cluster_tickets)
    share_pct = round((count / total_tickets) * 100) if total_tickets else 0

    categories = sorted({
        _canonicalize_category(t.get("category"))
        for t in cluster_tickets
    })
    departments = sorted({
        (t.get("department") or recommend_department(t.get("category"))).strip()
        for t in cluster_tickets
        if (t.get("department") or t.get("category"))
    })
    unique_customers = len({_unique_customer_key(t) for t in cluster_tickets})

    prio_counts = Counter((t.get("priority") or "Medium").strip() for t in cluster_tickets)
    priority_distribution = {p: int(prio_counts.get(p, 0)) for p in _PRIORITY_ORDER}

    sent_counts = Counter((t.get("sentiment") or "Neutral").strip() for t in cluster_tickets)
    sentiment_distribution = {s: int(sent_counts.get(s, 0)) for s in _SENTIMENT_ORDER}

    unresolved_count = sum(1 for t in cluster_tickets if (t.get("status") or "Open") != "Resolved")
    resolved_count = count - unresolved_count
    critical_high_count = priority_distribution["Critical"] + priority_distribution["High"]
    negative_count = sentiment_distribution["Negative"]

    impact_score = (
        count * 2
        + unique_customers * 2
        + unresolved_count * 2
        + priority_distribution["Critical"] * 4
        + priority_distribution["High"] * 2
        + negative_count
    )
    if (
        priority_distribution["Critical"] >= 1
        or (unresolved_count >= 2 and (critical_high_count >= 2 or unique_customers >= 2))
        or count >= 4
    ):
        impact_level = "High Impact"
    elif impact_score >= 6 or unresolved_count >= 1 or unique_customers >= 2:
        impact_level = "Medium Impact"
    else:
        impact_level = "Low Impact"

    drivers = [
        f"{count} complaints ({share_pct}% of total)",
        f"{unique_customers} unique customer{'s' if unique_customers != 1 else ''}",
        f"{unresolved_count} unresolved",
    ]
    if critical_high_count:
        drivers.append(f"{critical_high_count} Critical/High priority")
    if negative_count:
        drivers.append(f"{negative_count} negative sentiment")

    return {
        "ticket_count": count,
        "share_pct": share_pct,
        "categories": categories,
        "departments": departments,
        "unique_customers": unique_customers,
        "priority_distribution": priority_distribution,
        "sentiment_distribution": sentiment_distribution,
        "unresolved_count": unresolved_count,
        "resolved_count": resolved_count,
        "critical_high_count": critical_high_count,
        "negative_count": negative_count,
        "impact_score": impact_score,
        "impact_level": impact_level,
        "impact_summary": " · ".join(drivers),
    }


def _pair_should_cluster_locally(t_a, t_b):
    """Determine if two complaints share a genuinely specific issue locally."""
    text_a = re.sub(r"\s+", " ", (t_a.get("complaint") or t_a.get("summary") or "").strip().lower())
    text_b = re.sub(r"\s+", " ", (t_b.get("complaint") or t_b.get("summary") or "").strip().lower())
    if not text_a or not text_b:
        return False
    if text_a == text_b:
        return True

    spec_a = _cluster_specific_tokens(text_a)
    spec_b = _cluster_specific_tokens(text_b)
    shared = spec_a & spec_b
    if not shared:
        return False

    union = spec_a | spec_b
    spec_jaccard = len(shared) / len(union) if union else 0.0
    seq_ratio = SequenceMatcher(None, text_a, text_b).ratio()
    same_cat = _canonicalize_category(t_a.get("category")) == _canonicalize_category(t_b.get("category"))

    if spec_jaccard >= 0.34 and (same_cat or len(shared) >= 2):
        return True
    if seq_ratio >= 0.52 and len(shared) >= 2:
        return True
    if same_cat and len(shared) >= 2 and (spec_jaccard >= 0.24 or seq_ratio >= 0.42):
        return True
    return False


def _cluster_complaints_locally(tickets):
    """Group semantically/lexically related complaints into multi-ticket clusters."""
    n = len(tickets)
    if n < 2:
        return []

    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(n):
        for j in range(i + 1, n):
            if _pair_should_cluster_locally(tickets[i], tickets[j]):
                union(i, j)

    groups = {}
    for idx in range(n):
        groups.setdefault(find(idx), []).append(tickets[idx])

    clusters = [grp for grp in groups.values() if len(grp) >= 2]
    clusters.sort(key=lambda g: len(g), reverse=True)
    return clusters


def _extract_observed_facts(cluster_tickets):
    """Build strictly verified factual statements directly from the ticket rows."""
    cats = sorted({_canonicalize_category(t.get("category")) for t in cluster_tickets})
    depts = sorted({(t.get("department") or recommend_department(t.get("category"))).strip() for t in cluster_tickets})
    unique_cust = len({_unique_customer_key(t) for t in cluster_tickets})
    unresolved = sum(1 for t in cluster_tickets if (t.get("status") or "Open") != "Resolved")

    token_counts = Counter()
    for t in cluster_tickets:
        for tok in _cluster_specific_tokens(t.get("complaint") or t.get("summary") or ""):
            token_counts[tok] += 1
    repeated_terms = [
        tok for tok, freq in token_counts.most_common(6)
        if freq >= 2
    ]

    facts = [
        f"Verified across {len(cluster_tickets)} ticket(s) submitted by {unique_cust} unique customer(s).",
        f"Observed categories: {', '.join(cats)} (routed to {', '.join(depts)}).",
        f"Current status breakdown: {unresolved} unresolved, {len(cluster_tickets) - unresolved} resolved.",
    ]
    if repeated_terms:
        facts.append(f"Recurring terms directly in complaint text: {', '.join(repeated_terms)}.")
    else:
        facts.append("No specific product model, order batch, or external identifier was common across complaints.")
    return facts, repeated_terms


_FALLBACK_CLUSTER_GUIDANCE = {
    "Payment & Billing": (
        "Recurring billing or duplicate-charge failure during payment processing or checkout synchronization.",
        [
            {
                "action": "Review payment gateway transaction and settlement logs",
                "explanation": "Identifies whether duplicate charges are caused by retry loops, webhook delays, or pending authorizations.",
            },
            {
                "action": "Audit checkout idempotency and payment confirmation handling",
                "explanation": "Prevents customers from being billed multiple times when order creation stalls or times out.",
            },
            {
                "action": "Prioritize Finance & Payments reconciliation for affected unresolved tickets",
                "explanation": "Clears financial impact and reduces repeat escalations across affected customers.",
            },
        ],
    ),
    "Order & Delivery": (
        "Recurring fulfillment, packing, or carrier dispatch breakdown delaying customer shipments.",
        [
            {
                "action": "Audit warehouse packing queues and carrier handoff scans",
                "explanation": "Locates where orders stall between confirmation, packing, and shipping dispatch.",
            },
            {
                "action": "Verify order-sync alerts between Order Management and fulfillment partners",
                "explanation": "Surfaces stuck orders early before customers experience uncommunicated delays.",
            },
        ],
    ),
    "Product Issues": (
        "Possible recurring product defect, quality variance, or transit packaging weakness.",
        [
            {
                "action": "Investigate recurring product defects across affected items",
                "explanation": "Determines whether damage or malfunctions trace back to a batch, supplier, or handling issue.",
            },
            {
                "action": "Review fulfillment quality checks and protective packaging standards",
                "explanation": "Reduces repeat physical damage or wrong-item complaints before dispatch.",
            },
        ],
    ),
    "Returns & Refunds": (
        "Friction or processing delays in return approvals, reverse logistics, or refund disbursement.",
        [
            {
                "action": "Review return inspection turnaround and refund queue SLAs",
                "explanation": "Removes bottlenecks delaying customer reimbursements after items are returned.",
            },
            {
                "action": "Clarify return status tracking across Returns Department workflows",
                "explanation": "Reduces repeat customer follow-ups caused by missing status visibility.",
            },
        ],
    ),
    "Account & Subscription": (
        "Recurring friction in authentication, access controls, or subscription billing state updates.",
        [
            {
                "action": "Audit login, verification, and subscription state transitions",
                "explanation": "Identifies edge cases causing lockouts, failed renewals, or unexpected plan changes.",
            },
            {
                "action": "Add clearer self-service validation and Account Support escalation paths",
                "explanation": "Resolves recurring access issues faster without repeated support contacts.",
            },
        ],
    ),
    "Technical Support": (
        "Possible shared software defect, service instability, or environment-specific outage.",
        [
            {
                "action": "Correlate technical tickets against recent deployments and server error logs",
                "explanation": "Isolates shared regressions affecting multiple users across sessions.",
            },
            {
                "action": "Escalate widespread unresolved technical failures to on-call engineering",
                "explanation": "Prevents prolonged service disruption and reduces duplicate incident volume.",
            },
        ],
    ),
    "Service Quality": (
        "Recurring customer dissatisfaction with support communication, responsiveness, or handling consistency.",
        [
            {
                "action": "Review handling transcripts and escalation coaching for Customer Experience",
                "explanation": "Addresses communication gaps or inconsistent guidance reported across tickets.",
            },
            {
                "action": "Tighten SLA adherence and proactive status updates on stalled cases",
                "explanation": "Improves perceived service quality and prevents frustration-driven repeat complaints.",
            },
        ],
    ),
}


def _build_fallback_cluster_insights(cluster_tickets, idx):
    """Build conservative, data-grounded cluster title, hypothesis, and recommendations without AI."""
    facts, repeated_terms = _extract_observed_facts(cluster_tickets)
    primary_cat = Counter(_canonicalize_category(t.get("category")) for t in cluster_tickets).most_common(1)[0][0]

    if repeated_terms:
        topic_words = ", ".join(repeated_terms[:3])
        title = f"{primary_cat}: {topic_words.title()}"
    else:
        title = f"Recurring {primary_cat} Issue #{idx}"

    sample_summary = (cluster_tickets[0].get("summary") or cluster_tickets[0].get("complaint") or "").strip()
    if len(sample_summary) > 110:
        sample_summary = sample_summary[:107].rsplit(" ", 1)[0] + "..."

    pattern_summary = (
        f"{len(cluster_tickets)} complaints share closely aligned wording/context in {primary_cat} "
        f"(e.g., \"{sample_summary}\")."
    )
    default_rca, default_recs = _FALLBACK_CLUSTER_GUIDANCE.get(
        primary_cat,
        (
            "Insufficient technical detail in complaint text to confirm a single root cause; operational review is needed.",
            [
                {
                    "action": "Review grouped tickets manually with the assigned department lead",
                    "explanation": "Verifies common operational triggers that are not explicitly detailed in customer messages.",
                },
                {
                    "action": "Escalate widespread unresolved tickets if repeat contacts continue",
                    "explanation": "Ensures recurring customer impact is contained while root cause is investigated.",
                },
            ],
        ),
    )
    return {
        "title": title,
        "pattern_summary": pattern_summary,
        "affected_areas": repeated_terms[:4],
        "root_cause_hypothesis": f"Possible cause (unverified AI/heuristic hypothesis): {default_rca}",
        "recommendations": list(default_recs),
        "observed_facts": facts,
        "analysis_source": "Local Similarity Fallback",
    }


def _parse_intelligence_ai_response(raw_text, valid_ticket_ids):
    """Parse batched JSON pattern-clustering output strictly against existing ticket IDs."""
    if not raw_text:
        return None
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()

    try:
        payload = json.loads(cleaned)
    except Exception:
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            return None
        try:
            payload = json.loads(match.group(0))
        except Exception:
            return None

    if not isinstance(payload, dict) or not isinstance(payload.get("clusters"), list):
        return None

    assigned_ids = set()
    parsed_clusters = []
    for item in payload["clusters"]:
        if not isinstance(item, dict):
            continue
        raw_ids = item.get("ticket_ids")
        if not isinstance(raw_ids, list):
            continue

        clean_ids = []
        for raw_tid in raw_ids:
            try:
                tid = int(raw_tid)
            except (TypeError, ValueError):
                continue
            if tid in valid_ticket_ids and tid not in assigned_ids and tid not in clean_ids:
                clean_ids.append(tid)

        if len(clean_ids) < 2:
            continue

        title = str(item.get("title") or "").strip()[:100]
        pattern_summary = str(item.get("pattern_summary") or "").strip()[:260]
        rca = str(item.get("root_cause_hypothesis") or "").strip()[:340]
        if not title or not rca:
            continue

        raw_areas = item.get("affected_areas") if isinstance(item.get("affected_areas"), list) else []
        affected_areas = [str(a).strip()[:60] for a in raw_areas if str(a).strip()][:5]

        recs = []
        for rec in (item.get("recommendations") if isinstance(item.get("recommendations"), list) else []):
            if not isinstance(rec, dict):
                continue
            act = str(rec.get("action") or "").strip()[:180]
            exp = str(rec.get("explanation") or "").strip()[:260]
            if act and exp:
                recs.append({"action": act, "explanation": exp})
        if not recs:
            continue

        assigned_ids.update(clean_ids)
        parsed_clusters.append({
            "ticket_ids": clean_ids,
            "title": title,
            "pattern_summary": pattern_summary or title,
            "affected_areas": affected_areas,
            "root_cause_hypothesis": rca,
            "recommendations": recs[:3],
        })

    exec_recs = []
    for rec in (payload.get("executive_recommendations") if isinstance(payload.get("executive_recommendations"), list) else []):
        if not isinstance(rec, dict):
            continue
        act = str(rec.get("action") or "").strip()[:180]
        exp = str(rec.get("explanation") or "").strip()[:260]
        if act and exp:
            exec_recs.append({"action": act, "explanation": exp})

    return {
        "clusters": parsed_clusters,
        "executive_recommendations": exec_recs[:4],
    }


def _assemble_executive_recommendations(clusters, ai_exec_recs=None):
    """Combine AI business recommendations with high-impact escalation check if needed."""
    recs = list(ai_exec_recs or [])
    if not recs:
        seen_actions = set()
        for cl in clusters:
            for rec in cl.get("recommendations", []):
                key = rec["action"].lower()
                if key not in seen_actions:
                    seen_actions.add(key)
                    recs.append(rec)
                if len(recs) >= 4:
                    break
            if len(recs) >= 4:
                break

    widespread_unresolved = [
        cl for cl in clusters
        if cl["impact"]["unresolved_count"] >= 2 and cl["impact"]["impact_level"] == "High Impact"
    ]
    if widespread_unresolved and len(recs) < 4:
        titles = ", ".join(cl["title"] for cl in widespread_unresolved[:2])
        esc_action = "Escalate widespread unresolved high-impact complaint clusters"
        if not any(r["action"].lower() == esc_action.lower() for r in recs):
            recs.append({
                "action": esc_action,
                "explanation": f"High-impact recurring pattern(s) with multiple unresolved tickets require leadership review: {titles}.",
            })
    return recs[:4]


def _sanitize_intelligence_error(exc: Exception) -> str:
    """Return a user-safe, non-sensitive summary for an AI API failure."""
    if isinstance(exc, APITimeoutError):
        return "AI request timed out; showing deterministic local pattern clustering."
    if isinstance(exc, APIConnectionError):
        return "AI service could not be reached; showing deterministic local pattern clustering."
    if isinstance(exc, RateLimitError):
        return "AI rate limit reached (HTTP 429); showing deterministic local pattern clustering."
    if isinstance(exc, AuthenticationError):
        return "AI authentication failed; check environment credentials."
    if isinstance(exc, APIStatusError):
        code = getattr(exc, "status_code", "error")
        return f"AI service returned HTTP {code}; showing deterministic local pattern clustering."
    return f"AI request failed ({type(exc).__name__}); showing deterministic local pattern clustering."


def _invoke_intelligence_api(instructions_text: str, input_text: str):
    """Invoke Adaption responses API with controlled timeout, sufficient reasoning headroom, and zero retry loops."""
    request_kwargs = {
        "model": "qwen3.5-397b",
        "instructions": instructions_text,
        "input": input_text,
        "max_output_tokens": 8192,
        "temperature": 0.2,
    }
    # Use bounded single-attempt options on the live Adaption client while keeping mock patches working.
    is_unpatched_bound = (
        hasattr(client, "with_options")
        and getattr(type(client.responses), "create", None) is getattr(client.responses.create, "__func__", None)
    )
    if is_unpatched_bound:
        scoped_client = client.with_options(timeout=_INTEL_TIMEOUT, max_retries=0)
        return scoped_client.responses.create(**request_kwargs)
    return client.responses.create(**request_kwargs, timeout=_INTEL_TIMEOUT)


def analyze_complaint_intelligence(tickets, use_ai=True):
    """
    Analyze existing complaints collectively to detect recurring patterns,
    root-cause hypotheses, verified business impact, and actionable recommendations.
    Does not mutate ticket records or invent data when complaints are sparse.
    """
    total_tickets = len(tickets or [])
    if total_tickets < 2:
        return {
            "total_tickets": total_tickets,
            "recurring_issue_count": 0,
            "clustered_ticket_count": 0,
            "unclustered_ticket_count": total_tickets,
            "high_impact_cluster_count": 0,
            "unresolved_clustered_count": 0,
            "clusters": [],
            "executive_recommendations": [],
            "insufficient_data": True,
            "analysis_mode": "Insufficient Data",
            "fallback_reason": "",
            "status_note": (
                "At least 2 submitted complaints are required to detect recurring patterns across tickets."
            ),
        }

    # Cap batched prompt input cleanly for large workspaces while preserving newest tickets
    ordered = sorted(tickets, key=lambda t: int(t.get("id") or 0), reverse=True)
    analysis_scope = ordered[:60]
    ticket_by_id = {int(t["id"]): t for t in analysis_scope}
    valid_ids = set(ticket_by_id.keys())

    ai_parsed = None
    analysis_mode = "Local Pattern Clustering"
    fallback_reason = "" if not use_ai else ""

    if use_ai:
        compact_items = [
            {
                "id": int(t["id"]),
                "category": _canonicalize_category(t.get("category")),
                "complaint": (t.get("complaint") or t.get("summary") or "").strip()[:240],
            }
            for t in analysis_scope
        ]
        intel_instructions = (
            "Group recurring customer complaints (>= 2 tickets about the same operational/product/billing issue). "
            "Do NOT merge unrelated tickets sharing generic words like 'order', 'item', 'product', 'issue', or 'service'. "
            "Each ticket ID may appear in at most one cluster. Leave isolated singletons unclustered. "
            "Only list explicitly mentioned items in affected_areas (else []). "
            "Frame root_cause_hypothesis as a possible hypothesis without inventing SKUs, logs, or policies. "
            "Return ONLY valid JSON: "
            '{"clusters":[{"title":"...","ticket_ids":[1,2],"pattern_summary":"...",'
            '"affected_areas":[],"root_cause_hypothesis":"Possible cause: ...", '
            '"recommendations":[{"action":"...","explanation":"..."}]}],'
            '"executive_recommendations":[{"action":"...","explanation":"..."}]}'
        )
        try:
            response = _invoke_intelligence_api(
                intel_instructions,
                json.dumps(compact_items, ensure_ascii=True),
            )
            raw_text = getattr(response, "output_text", None)
            parsed = _parse_intelligence_ai_response(raw_text, valid_ids)
            if parsed is not None:
                ai_parsed = parsed
                analysis_mode = "AI Semantic Clustering"
            else:
                fallback_reason = "AI response was empty or invalid JSON; showing deterministic local pattern clustering."
                print("Complaint Intelligence AI returned unparseable output; using local clustering fallback.")
        except Exception as exc:
            fallback_reason = _sanitize_intelligence_error(exc)
            print(f"Complaint Intelligence AI analysis failed ({type(exc).__name__}); using local clustering fallback.")

    assembled_clusters = []
    clustered_ids = set()

    if ai_parsed is not None:
        for raw_cl in ai_parsed["clusters"]:
            cl_tickets = [ticket_by_id[tid] for tid in raw_cl["ticket_ids"] if tid in ticket_by_id]
            if len(cl_tickets) < 2:
                continue
            facts, _ = _extract_observed_facts(cl_tickets)
            impact = compute_cluster_business_impact(cl_tickets, total_tickets)
            assembled_clusters.append({
                "cluster_id": "",
                "title": raw_cl["title"],
                "ticket_ids": [int(t["id"]) for t in cl_tickets],
                "pattern_summary": raw_cl["pattern_summary"],
                "affected_areas": raw_cl["affected_areas"],
                "root_cause_hypothesis": raw_cl["root_cause_hypothesis"],
                "recommendations": raw_cl["recommendations"],
                "observed_facts": facts,
                "impact": impact,
                "analysis_source": "AI-Generated Hypothesis & Pattern Summary",
            })
            clustered_ids.update(int(t["id"]) for t in cl_tickets)
    else:
        local_groups = _cluster_complaints_locally(analysis_scope)
        for idx, grp in enumerate(local_groups, start=1):
            fallback_meta = _build_fallback_cluster_insights(grp, idx)
            impact = compute_cluster_business_impact(grp, total_tickets)
            assembled_clusters.append({
                "cluster_id": "",
                "title": fallback_meta["title"],
                "ticket_ids": [int(t["id"]) for t in grp],
                "pattern_summary": fallback_meta["pattern_summary"],
                "affected_areas": fallback_meta["affected_areas"],
                "root_cause_hypothesis": fallback_meta["root_cause_hypothesis"],
                "recommendations": fallback_meta["recommendations"],
                "observed_facts": fallback_meta["observed_facts"],
                "impact": impact,
                "analysis_source": fallback_meta["analysis_source"],
            })
            clustered_ids.update(int(t["id"]) for t in grp)

    # Sort highest-impact clusters first, then assign stable sequential CL-01..CL-N IDs
    assembled_clusters.sort(
        key=lambda c: (c["impact"]["impact_score"], c["impact"]["ticket_count"]),
        reverse=True,
    )
    for idx, cluster in enumerate(assembled_clusters, start=1):
        cluster["cluster_id"] = f"CL-{idx:02d}"

    high_impact_count = sum(1 for c in assembled_clusters if c["impact"]["impact_level"] == "High Impact")
    unresolved_clustered = sum(c["impact"]["unresolved_count"] for c in assembled_clusters)
    exec_recs = _assemble_executive_recommendations(
        assembled_clusters,
        ai_parsed.get("executive_recommendations") if ai_parsed else None,
    )

    status_note = (
        f"Detected {len(assembled_clusters)} recurring complaint cluster(s) covering "
        f"{len(clustered_ids)} of {total_tickets} ticket(s)."
        if assembled_clusters
        else f"Analyzed {total_tickets} complaint(s): no recurring multi-ticket patterns detected yet."
    )

    return {
        "total_tickets": total_tickets,
        "recurring_issue_count": len(assembled_clusters),
        "clustered_ticket_count": len(clustered_ids),
        "unclustered_ticket_count": max(0, total_tickets - len(clustered_ids)),
        "high_impact_cluster_count": high_impact_count,
        "unresolved_clustered_count": unresolved_clustered,
        "clusters": assembled_clusters,
        "executive_recommendations": exec_recs,
        "insufficient_data": len(assembled_clusters) == 0,
        "analysis_mode": analysis_mode,
        "fallback_reason": fallback_reason,
        "status_note": status_note,
    }

    