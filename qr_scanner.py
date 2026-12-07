import cv2

# Load QR code image
image = cv2.imread("sample_qr.png")

if image is None:
    print("Error: QR image not found!")
else:
    detector = cv2.QRCodeDetector()

    data, points, _ = detector.detectAndDecode(image)

    if data:
        print("QR Code Detected!")
        print("Extracted Data:", data)
    else:
        print("No QR Code Found!")