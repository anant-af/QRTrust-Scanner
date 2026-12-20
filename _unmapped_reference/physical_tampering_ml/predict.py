from ultralytics import YOLO

model = YOLO(
    r"C:\Users\raika\QRShield-LLM\runs\detect\physical_tampering\runs\qr_tamper_smoke\weights\best.pt"
)

results = model.predict(
    source=r"C:\Users\raika\OneDrive\Desktop\training\tampered",
    conf=0.25,
    save=True
)

print("Prediction complete!")
