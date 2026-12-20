import * as ZXing from 'html5-qrcode/third_party/zxing-js.umd.js';

let nativeDetectorInstance = null;
let nativeDetectorChecked = false;

function getNativeBarcodeDetector() {
  if (nativeDetectorChecked) return nativeDetectorInstance;
  nativeDetectorChecked = true;
  try {
    if (typeof window !== 'undefined' && 'BarcodeDetector' in window) {
      nativeDetectorInstance = new window.BarcodeDetector({ formats: ['qr_code'] });
    }
  } catch {
    nativeDetectorInstance = null;
  }
  return nativeDetectorInstance;
}

const zxingHintsHarder = new Map();
zxingHintsHarder.set(ZXing.DecodeHintType.POSSIBLE_FORMATS, [ZXing.BarcodeFormat.QR_CODE]);
zxingHintsHarder.set(ZXing.DecodeHintType.TRY_HARDER, true);

const zxingReader = new ZXing.QRCodeReader();

function decodeCanvasWithZXing(canvas, { inverted = false, useGlobal = false } = {}) {
  const baseSource = new ZXing.HTMLCanvasElementLuminanceSource(canvas);
  const source = inverted ? new ZXing.InvertedLuminanceSource(baseSource) : baseSource;
  const binarizer = useGlobal
    ? new ZXing.GlobalHistogramBinarizer(source)
    : new ZXing.HybridBinarizer(source);
  const bitmap = new ZXing.BinaryBitmap(binarizer);
  const result = zxingReader.decode(bitmap, zxingHintsHarder);
  return result?.getText ? result.getText() : result?.text || null;
}

function tryZXingVariants(canvas, { includeSlowVariants = true } = {}) {
  const attempts = [
    { inverted: false, useGlobal: false },
    ...(includeSlowVariants
      ? [
          { inverted: false, useGlobal: true },
          { inverted: true, useGlobal: false },
          { inverted: true, useGlobal: true },
        ]
      : []),
  ];

  for (const opts of attempts) {
    try {
      const text = decodeCanvasWithZXing(canvas, opts);
      if (text) return text;
    } catch {
      // Expected when no QR code matches this pass
    }
  }
  return null;
}

export function createVideoDecoderSession() {
  const cropCanvas = document.createElement('canvas');
  const fullCanvas = document.createElement('canvas');
  const cropCtx = cropCanvas.getContext('2d', { willReadFrequently: true });
  const fullCtx = fullCanvas.getContext('2d', { willReadFrequently: true });
  let frameCount = 0;

  return async function decodeVideoFrame(video) {
    if (!video || video.readyState < 2 || !video.videoWidth || !video.videoHeight) {
      return null;
    }

    frameCount += 1;
    const vw = video.videoWidth;
    const vh = video.videoHeight;

    // 1. Native BarcodeDetector directly on live video (fast, GPU-backed, distortion-free)
    const detector = getNativeBarcodeDetector();
    if (detector) {
      try {
        const codes = await detector.detect(video);
        if (codes && codes.length > 0 && codes[0].rawValue) {
          return codes[0].rawValue;
        }
      } catch {
        // Ignore transient detect errors and fall back to ZXing
      }
    }

    // 2. Center square crop (matches the 1:1 object-fit: cover viewfinder with zero aspect distortion)
    const side = Math.min(vw, vh);
    const cropTarget = Math.min(side, 800);
    if (cropCanvas.width !== cropTarget || cropCanvas.height !== cropTarget) {
      cropCanvas.width = cropTarget;
      cropCanvas.height = cropTarget;
    }
    const sx = Math.floor((vw - side) / 2);
    const sy = Math.floor((vh - side) / 2);

    if (cropCtx) {
      cropCtx.setTransform(1, 0, 0, 1, 0, 0);
      cropCtx.drawImage(video, sx, sy, side, side, 0, 0, cropTarget, cropTarget);
      const cropHit = tryZXingVariants(cropCanvas, { includeSlowVariants: frameCount % 3 === 0 });
      if (cropHit) return cropHit;

      // Check horizontally mirrored center crop every 4th frame (for mirrored laptop webcams)
      if (frameCount % 4 === 0) {
        cropCtx.save();
        cropCtx.translate(cropTarget, 0);
        cropCtx.scale(-1, 1);
        cropCtx.drawImage(video, sx, sy, side, side, 0, 0, cropTarget, cropTarget);
        cropCtx.restore();
        const mirroredHit = tryZXingVariants(cropCanvas, { includeSlowVariants: false });
        if (mirroredHit) return mirroredHit;
      }
    }

    // 3. Full undistorted frame every 2nd frame (handles QR codes held further back or off-center)
    if (frameCount % 2 === 0 && fullCtx) {
      const scale = Math.min(1, 960 / Math.max(vw, vh));
      const fw = Math.max(1, Math.round(vw * scale));
      const fh = Math.max(1, Math.round(vh * scale));
      if (fullCanvas.width !== fw || fullCanvas.height !== fh) {
        fullCanvas.width = fw;
        fullCanvas.height = fh;
      }
      fullCtx.drawImage(video, 0, 0, vw, vh, 0, 0, fw, fh);
      const fullHit = tryZXingVariants(fullCanvas, { includeSlowVariants: frameCount % 6 === 0 });
      if (fullHit) return fullHit;
    }

    return null;
  };
}

function loadImageElement(file) {
  return new Promise((resolve, reject) => {
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(objectUrl);
      resolve(img);
    };
    img.onerror = (err) => {
      URL.revokeObjectURL(objectUrl);
      reject(err);
    };
    img.src = objectUrl;
  });
}

function drawWithPadding(source, width, height, padding, bgColor) {
  const canvas = document.createElement('canvas');
  canvas.width = width + padding * 2;
  canvas.height = height + padding * 2;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.fillStyle = bgColor;
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(source, padding, padding, width, height);
  return canvas;
}

export async function decodeImageFile(file) {
  if (!file) throw new Error('No image file provided.');

  const img = await loadImageElement(file);
  const nw = img.naturalWidth || img.width;
  const nh = img.naturalHeight || img.height;
  if (!nw || !nh) throw new Error('Invalid image dimensions.');

  const detector = getNativeBarcodeDetector();

  // Try multiple scales + quiet-zone padding (handles tightly cropped screenshots & 4K photos)
  const sizes = [];
  const maxDim = Math.max(nw, nh);
  if (maxDim <= 1600) {
    sizes.push({ w: nw, h: nh });
  } else {
    const s1 = 1400 / maxDim;
    sizes.push({ w: Math.round(nw * s1), h: Math.round(nh * s1) });
  }
  if (maxDim > 800) {
    const s2 = 720 / maxDim;
    sizes.push({ w: Math.round(nw * s2), h: Math.round(nh * s2) });
  } else if (maxDim < 240) {
    const sUp = 400 / maxDim;
    sizes.push({ w: Math.round(nw * sUp), h: Math.round(nh * sUp) });
  }

  for (const { w, h } of sizes) {
    for (const bg of ['#ffffff', '#000000']) {
      const canvas = drawWithPadding(img, w, h, 32, bg);

      if (detector) {
        try {
          const codes = await detector.detect(canvas);
          if (codes && codes.length > 0 && codes[0].rawValue) {
            return codes[0].rawValue;
          }
        } catch {
          // Fall through to ZXing
        }
      }

      const hit = tryZXingVariants(canvas, { includeSlowVariants: true });
      if (hit) return hit;
    }
  }

  throw new Error('Could not detect a QR code in the uploaded image.');
}
