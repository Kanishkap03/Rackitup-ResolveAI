from dotenv import load_dotenv
from adaption import Adaption

load_dotenv()

client = Adaption()

def generate_ai_reply(complaint, category, priority, sentiment):

    try:
        response = client.responses.create(
            model="qwen3.5-397b",

            instructions="""
            You are ResolveAI, a professional customer support assistant.

            Generate a short, empathetic and professional reply.

            Rules:
            1. Never claim a refund has been processed.
            2. Never claim an order has been shipped or resent.
            3. Never invent tracking details or delivery dates.
            4. Never claim an issue has been resolved.
            5. Do not invent actions taken by the business.
            6. If necessary, say the team will investigate.
            7. Keep the response under 100 words.
            8. Return only the customer-facing reply.
            9. Never promise a specific response time.
            10. Never guarantee that the business will contact the customer.
            11. Do not claim that an investigation has already started.
            12. Describe proposed actions as suggestions, not completed actions.
            13. Do not invent communication channels such as email or phone.
            """,

            input=f"""
            Customer complaint: {complaint}

            Category: {category}
            Priority: {priority}
            Sentiment: {sentiment}
            """
        )

        return response.output_text.strip()

    except Exception as e:
        print("AI reply generation failed:", e)

        return (
            "Thank you for contacting us. "
            "We apologize for the inconvenience. "
            "Our team will review your complaint."
        )

    
def analyze_complaint(complaint):
    """
    Analyze a customer complaint using basic keyword rules.
    Returns structured information for the ticket database.
    """

    text = complaint.strip().lower()

    if not text:
        raise ValueError("Complaint cannot be empty.")

    # 1. Category classification
    categories = {
        "Payment": [
            "payment", "paid", "money", "refund",
            "transaction", "charged", "billing"
        ],
        "Delivery": [
            "delivery", "delivered", "shipping",
            "order", "parcel", "late"
        ],
        "Product": [
            "product", "damaged", "defective",
            "broken", "quality", "faulty"
        ],
        "Service": [
            "staff", "service", "support",
            "rude", "employee", "behaviour"
        ]
    }

    category = "General"

    for name, keywords in categories.items():
        if any(word in text for word in keywords):
            category = name
            break

    # 2. Priority detection
    high_priority_words = [
    "urgent",
    "fraud",
    "stolen",
    "charged twice",
    "paid twice",
    "payment twice",
    "double charged",
    "not received",
    "not delivered",
    "immediately",
    "serious"
]

    low_priority_words = [
        "suggestion", "feedback", "minor",
        "just asking"
    ]

    if any(word in text for word in high_priority_words):
        priority = "High"
    elif any(word in text for word in low_priority_words):
        priority = "Low"
    else:
        priority = "Medium"

    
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

    # 5. AI-generated customer reply
    reply = generate_ai_reply(
        complaint,
        category,
        priority,
        sentiment
    )

    return {
        "category": category,
        "priority": priority,
        "sentiment": sentiment,
        "summary": summary,
        "reply": reply
    }