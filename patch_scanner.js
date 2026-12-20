const fs = require('fs');
const p = 'QRTrust/frontend/src/pages/Scanner.jsx';
let code = fs.readFileSync(p, 'utf8');

const regex = /await html5QrCodeRef\.current\.start\([\s\S]*?onScanFailure\s*\);/;

const replacement = `await html5QrCodeRef.current.start(
            preferredCameraId,
            {
              fps: 15,
              // Let it use the full resolution of the camera
              videoConstraints: {
                facingMode: "environment",
                advanced: [{ focusMode: "continuous" }]
              },
              // Enable native browser hardware scanning if available
              experimentalFeatures: {
                useBarCodeDetectorIfSupported: true
              },
              // Only look for QR codes to save CPU cycles
              formatsToSupport: [ 0 ] // 0 is Html5QrcodeSupportedFormats.QR_CODE
            },
            onScanSuccess,
            onScanFailure
          );`;

code = code.replace(regex, replacement);
fs.writeFileSync(p, code, 'utf8');
