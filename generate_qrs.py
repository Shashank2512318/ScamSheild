import os
import qrcode

# Create a folder to store our demo QR images
os.makedirs("test_qrs", exist_ok=True)

samples = {
    "fake_refund_qr.png": "upi://pay?pa=refund.officer99@ybl&pn=HDFC%20Refund&am=4999&tn=Cashback%20Refund",
    "fake_kyc_url_qr.png": "http://hdfc-kyc-update.xyz/verify",
    "genuine_shop_qr.png": "upi://pay?pa=cafedemo@icici&pn=Demo%20Cafe&cu=INR",
}

for filename, payload in samples.items():
    img = qrcode.make(payload)
    path = os.path.join("test_qrs", filename)
    img.save(path)
    print(f"Created: {path}  -->  {payload}")