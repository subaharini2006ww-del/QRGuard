import streamlit as st
import cv2
import numpy as np 
from urllib.parse import urlparse,parse_qs
from datetime import datetime

# scan history setup
if "scan_history"not in st.session_state:
    st.session_state.scan_history=[]

# URL Security Analysis Function
def check_url_security(url):
    parsed_url = urlparse(url)
    warnings = []

    if parsed_url.scheme != "https":
        warnings.append("Website is not using HTTPS")

    if not parsed_url.hostname:
        warnings.append("Invalid website address")

    hostname = parsed_url.hostname or ""

    if "@" in url:
        warnings.append("URL contains an unusual @ symbol")

    if len(url) > 100:
        warnings.append("URL is unusually long")

    if hostname.count(".") >= 4:
        warnings.append("URL contains many subdomains")

    if warnings:
        return "Suspicious", warnings

    return "No obvious warning found", []


st.set_page_config(
    page_title="QRGuard - Security Scanner",
    page_icon="🛡️",
    layout="centered"
)

st.markdown("""
<style>
.stApp {
    background-color: #0E1117;
    color: white;
}

h1, h2, h3, p, label {
    color: white;
}

.stButton button,
.stDownloadButton button {
    background-color: #12345A;
    color: white;
    border-radius: 8px;
}
""", unsafe_allow_html=True)

st.title("🛡️ QRGuard")
if "scan_history" not in st.session_state:
    st.session_state.scan_history = [] 
st.subheader("QR Code-Based URL Security Scanner")

st.write(
    "Scan QR codes, extract URLs and identify "
    "potential security warning indicators."
)

st.divider()
uploaded_file = st.file_uploader(
    "Upload your QR Code",
    type=["png", "jpg", "jpeg"]
)
camera_image = st.camera_input("Scan QR Code Using Camera")

if camera_image is not None:
    uploaded_file = camera_image

if uploaded_file is not None:

    file_bytes = np.asarray(
        bytearray(uploaded_file.read()),
        dtype=np.uint8
    )

    image = cv2.imdecode(
        file_bytes,
        cv2.IMREAD_COLOR
    )

    if image is None:
        st.error("Unable to read image!")
        st.stop()

    detector = cv2.QRCodeDetector()

    resized_image = cv2.resize(
        image,
        None,
        fx=1.5,
        fy=1.5
    )

    data, points, _ = detector.detectAndDecode(resized_image)

    if data:
     st.success("QR Code Detected!")
     st.write("Extracted Data:", data)
     scan_type="Unknown"
     scan_time = datetime.now().strftime("%d-%m-%Y %I:%M:%S %p")

     st.subheader("QR Code Type")

    if data.startswith(("https://", "http://")):
        st.info("Website URL QR Code")

    elif data.startswith("upi://"):
        st.info("UPI Payment QR Code")

        from urllib.parse import urlparse, parse_qs

        upi_data = urlparse(data)
        params = parse_qs(upi_data.query)

        upi_id = params.get("pa", ["Not Found"])[0]
        receiver = params.get("pn", ["Not Found"])[0]

        st.subheader("UPI Security Check")
        st.write("UPI ID:",upi_id)
        st.write("Receiver Name:",receiver)
        st.warning("⚠️ Before making payment,verify the UPI ID and Receiver name in your UPI app.")

    else:
        st.info("Normal Text QR Code")

        if data.startswith(("https://", "http://")):

            st.info("URL detected!")

            result, warnings = check_url_security(data)

            st.subheader("URL Security Analysis")
            parsed_url = urlparse(data)

            st.write("Website Domain:", parsed_url.hostname)
            st.write("Protocol:", parsed_url.scheme.upper())
            st.write("Total Risk Indicators:", len(warnings))
            # Risk Level Classification
            risk_count = len(warnings)

            if risk_count == 0:
                risk_level = "Low Risk"
            elif risk_count <= 2:
                risk_level = "Medium Risk"
            else:
                risk_level = "High Risk"

            st.subheader("Final Risk Report")


            if risk_level == "Low Risk":
                st.success("Risk Level: " + risk_level)

            elif risk_level == "Medium Risk":
                st.warning("Risk Level: " + risk_level)

            else:
                st.error("Risk Level: " + risk_level)
            # Generate Security Report

            report = f"""
         ================================
             QRGuard SECURITY REPORT
         ================================

         Extracted URL: {data}

         Website Domain: {parsed_url.hostname}

         Protocol: {parsed_url.scheme.upper()}

         Total Risk Indicators: {len(warnings)}

         Risk Level: {risk_level}

         Security Warnings:
         """
            if warnings:
                for warning in warnings:
                    report += "\n- " + warning
            else:
                report += "\nNo obvious warning found."

            report += "\n\nNote: This is a basic rule-based analysis."
            report += "\nIt does not guarantee website safety."

            st.download_button(
                label="Download Security Report",
                data=report,
                file_name="QRGuard_Security_Report.txt",
                mime="text/plain"
            )
            if warnings:
                st.warning("Suspicious URL indicators found!")

                for warning in warnings:
                    st.write("Warning:", warning)

                st.write("Result:", result)

            else:
                st.success("No obvious warning found.")
                st.write("Result:", result)

        elif not data.startswith("upi://"):
            st.warning("This QR code contains text, not a URL.")

        else:
          st.error("No QR Code Found!")