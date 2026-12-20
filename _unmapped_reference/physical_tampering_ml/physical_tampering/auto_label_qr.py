import cv2
from pathlib import Path

DATASET = Path(r"C:\Users\raika\QRShield-LLM\physical_tampering\dataset")

detector = cv2.QRCodeDetector()


def detect_qr(image):
    """
    Try several QR detection methods and image variants.
    Returns points or None.
    """

    h, w = image.shape[:2]

    variants = [
        ("original", image, 1.0),
    ]

    # Upscaled versions
    for scale in [1.5, 2.0]:
        resized = cv2.resize(
            image,
            None,
            fx=scale,
            fy=scale,
            interpolation=cv2.INTER_CUBIC
        )
        variants.append((f"upscale_{scale}", resized, scale))

    # Grayscale
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    variants.append(("gray", gray, 1.0))

    # Contrast enhanced
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    enhanced = clahe.apply(gray)
    variants.append(("clahe", enhanced, 1.0))

    for name, img, scale in variants:

        # Method 1: direct detection
        try:
            ok, points = detector.detect(img)

            if ok and points is not None:
                points = points.reshape(-1, 2) / scale
                return points
        except Exception:
            pass

        # Method 2: decode + detect
        try:
            data, points, _ = detector.detectAndDecode(img)

            if points is not None:
                points = points.reshape(-1, 2) / scale
                return points
        except Exception:
            pass

    return None


def save_label(image_path, label_path):
    image = cv2.imread(str(image_path))

    if image is None:
        return False, "image_read_failed"

    h, w = image.shape[:2]

    points = detect_qr(image)

    if points is None:
        return False, "qr_not_detected"

    x_min = max(0, float(points[:, 0].min()))
    y_min = max(0, float(points[:, 1].min()))
    x_max = min(w, float(points[:, 0].max()))
    y_max = min(h, float(points[:, 1].max()))

    box_w = x_max - x_min
    box_h = y_max - y_min

    if box_w <= 2 or box_h <= 2:
        return False, "invalid_box"

    x_center = ((x_min + x_max) / 2) / w
    y_center = ((y_min + y_max) / 2) / h
    width = box_w / w
    height = box_h / h

    # Class 0 = qr_code
    label = f"0 {x_center:.6f} {y_center:.6f} {width:.6f} {height:.6f}"

    label_path.write_text(label, encoding="utf-8")

    return True, "ok"


for split in ["train", "val"]:

    image_dir = DATASET / "images" / split
    label_dir = DATASET / "labels" / split

    label_dir.mkdir(parents=True, exist_ok=True)

    images = (
        list(image_dir.glob("*.jpg"))
        + list(image_dir.glob("*.jpeg"))
        + list(image_dir.glob("*.png"))
    )

    success = 0
    failed = []

    for image_path in images:

        label_path = label_dir / f"{image_path.stem}.txt"

        ok, reason = save_label(image_path, label_path)

        if ok:
            success += 1
        else:
            failed.append(f"{image_path.name} -> {reason}")

    print(f"\n{split.upper()}")
    print(f"Images: {len(images)}")
    print(f"Labels created: {success}")
    print(f"Failed: {len(failed)}")

    if failed:
        print("\nFailed images:")
        for item in failed:
            print(" -", item)