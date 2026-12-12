
import streamlit as st
import pandas as pd

from database import (
    create_table,
    add_ticket,
    get_tickets,
    update_status
)

from ai_engine import analyze_complaint


# ----------------------------------
# PAGE CONFIGURATION
# ----------------------------------

st.set_page_config(
    page_title="ResolveAI",
    page_icon="🎫",
    layout="wide"
)

create_table()


# ----------------------------------
# SIDEBAR
# ----------------------------------

st.sidebar.title("🎫 ResolveAI")
st.sidebar.caption("Smart Complaint Management")

page = st.sidebar.radio(
    "Navigation",
    ["Submit Complaint", "Admin Dashboard"]
)

st.sidebar.divider()

st.sidebar.caption(
    "Helping small businesses resolve customer issues."
)


# ----------------------------------
# PAGE 1: SUBMIT COMPLAINT
# ----------------------------------

if page == "Submit Complaint":

    st.title("Submit a Complaint")

    st.write(
        "Tell us about your experience. "
        "Our system will analyze your complaint "
        "and create a support ticket."
    )

    with st.form("complaint_form"):

        customer_name = st.text_input(
            "Customer Name",
            placeholder="Enter your name"
        )

        complaint = st.text_area(
            "Describe your complaint",
            placeholder=(
                "Example: I paid twice for my order "
                "but the product was not delivered."
            ),
            height=150
        )

        submitted = st.form_submit_button(
            "Submit Complaint",
            use_container_width=True
        )

        if submitted:

            if not customer_name.strip():
                st.error("Please enter your name.")

            elif not complaint.strip():
                st.error("Please describe your complaint.")

            else:
                try:
                    analysis = analyze_complaint(complaint)

                    ticket_id = add_ticket(
                        customer_name.strip(),
                        complaint.strip(),
                        analysis
                    )

                    st.success(
                        f"Complaint submitted successfully! "
                        f"Your Ticket ID is #{ticket_id}"
                    )

                    st.subheader("Complaint Analysis")

                    col1, col2, col3 = st.columns(3)

                    col1.metric(
                        "Category",
                        analysis["category"]
                    )

                    col2.metric(
                        "Priority",
                        analysis["priority"]
                    )

                    col3.metric(
                        "Sentiment",
                        analysis["sentiment"]
                    )

                    st.write("**Complaint Summary**")
                    st.info(analysis["summary"])

                    st.write("**AI-Generated Customer Reply**")
                    st.success(analysis["reply"])

                    st.caption(
                        "Complaint classification uses "
                        "rule-based analysis, while customer "
                        "replies are generated using AI."
                    )

                except Exception as error:
                    st.error(
                        f"Unable to submit complaint: {error}"
                    )


# ----------------------------------
# PAGE 2: ADMIN DASHBOARD
# ----------------------------------

elif page == "Admin Dashboard":

    st.title("Admin Dashboard")

    st.write(
        "Monitor complaint activity, analyze customer "
        "sentiment and manage support tickets."
    )

    tickets = get_tickets()

    if not tickets:

        st.info(
            "No complaints have been submitted yet. "
            "Submit a test complaint to get started."
        )

    else:

        columns = [
            "ID",
            "Customer",
            "Complaint",
            "Category",
            "Priority",
            "Sentiment",
            "Summary",
            "Suggested Reply",
            "Status",
            "Created At"
        ]

        df = pd.DataFrame(
            tickets,
            columns=columns
        )

        # ----------------------------------
        # DASHBOARD METRICS
        # ----------------------------------

        total = len(df)

        open_count = len(
            df[df["Status"] == "Open"]
        )

        in_progress_count = len(
            df[df["Status"] == "In Progress"]
        )

        resolved_count = len(
            df[df["Status"] == "Resolved"]
        )

        high_priority = len(
            df[df["Priority"] == "High"]
        )

        st.subheader("Ticket Overview")

        col1, col2, col3, col4, col5 = st.columns(5)

        col1.metric("Total Tickets", total)
        col2.metric("Open", open_count)
        col3.metric("In Progress", in_progress_count)
        col4.metric("Resolved", resolved_count)
        col5.metric("High Priority", high_priority)

        st.divider()

        # ----------------------------------
        # ANALYTICS
        # ----------------------------------

        st.subheader("Complaint Analytics")

        chart_col1, chart_col2 = st.columns(2)

        with chart_col1:

            st.write("**Complaints by Category**")

            category_counts = (
                df["Category"]
                .value_counts()
                .rename_axis("Category")
            )

            st.bar_chart(category_counts)

        with chart_col2:

            st.write("**Customer Sentiment**")

            sentiment_counts = (
                df["Sentiment"]
                .value_counts()
                .rename_axis("Sentiment")
            )

            st.bar_chart(sentiment_counts)

        st.divider()

        # ----------------------------------
        # TICKET TABLE
        # ----------------------------------

        st.subheader("All Complaints")

        st.dataframe(
            df[
                [
                    "ID",
                    "Customer",
                    "Category",
                    "Priority",
                    "Sentiment",
                    "Status",
                    "Created At"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        # ----------------------------------
        # TICKET DETAILS
        # ----------------------------------

        st.subheader("Manage a Ticket")

        ticket_id = st.selectbox(
            "Select Ticket ID",
            df["ID"].tolist()
        )

        selected = df[
            df["ID"] == ticket_id
        ].iloc[0]

        st.write(f"**Customer:** {selected['Customer']}")
        st.write(f"**Category:** {selected['Category']}")
        st.write(f"**Priority:** {selected['Priority']}")
        st.write(f"**Sentiment:** {selected['Sentiment']}")
        st.write(f"**Current Status:** {selected['Status']}")

        st.write("**Original Complaint**")
        st.info(selected["Complaint"])

        st.write("**Complaint Summary**")
        st.write(selected["Summary"])

        st.write("**AI-Generated Customer Reply**")
        st.success(selected["Suggested Reply"])

        # ----------------------------------
        # UPDATE TICKET STATUS
        # ----------------------------------

        statuses = [
            "Open",
            "In Progress",
            "Resolved"
        ]

        current_status = selected["Status"]

        new_status = st.selectbox(
            "Update Ticket Status",
            statuses,
            index=statuses.index(current_status),
            key=f"status_{ticket_id}"
        )

        if st.button("Save Status", type="primary"):

            if new_status == current_status:

                st.info("No status changes to save.")

            else:

                updated = update_status(
                    ticket_id,
                    new_status
                )

                if updated:
                    st.success("Ticket status updated!")
                    st.rerun()

                else:
                    st.error("Ticket could not be updated.")
