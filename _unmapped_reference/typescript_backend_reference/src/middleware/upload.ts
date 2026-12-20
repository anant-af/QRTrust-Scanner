import multer from "multer";
import { MAX_PAYLOAD_LENGTH } from "../config/constants.js";
import { errors } from "../utils/errors.js";

/**
 * In-memory, single-file upload with hard limits on every dimension multer can bound.
 * The MIME type is client-controlled and only a cheap first filter; the real validation is
 * that `sharp` must be able to decode the bytes.
 */
export function createImageUpload(maxFileBytes: number) {
  return multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: maxFileBytes,
      files: 1,
      fields: 8,
      fieldSize: MAX_PAYLOAD_LENGTH * 4,
      parts: 10
    },
    fileFilter: (_req, file, callback) => {
      if (file.mimetype.startsWith("image/")) {
        callback(null, true);
        return;
      }

      callback(errors.unsupportedMediaType("Only image uploads are supported for QR decoding."));
    }
  }).single("image");
}
