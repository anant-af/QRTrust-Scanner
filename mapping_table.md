# Mapping Table

The workspace is almost perfectly aligned with the requested structure already! The components, services, and routes have previously been sorted correctly.

To strictly satisfy the structure constraints (specifically, ensuring `models/` contains **only** the models and their constants/validators), a few files must be merged and moved.

| Old Path | New Path | Target | Action |
| --- | --- | --- | --- |
| `QRTrust/backend/models/index.js` | `QRTrust/backend/config/db.js` | backend | Merge into db.js (update require paths in tests) |
| `QRTrust/backend/models/initDatabase.js` | `QRTrust/backend/config/db.js` | backend | Merge into db.js |
| `QRTrust/backend/models/mongoSchemas.js` | `QRTrust/backend/config/db.js` | backend | Merge into db.js |
| `ORGANIZATION_REPORT.md` | `_unmapped_reference/ORGANIZATION_REPORT.md` | unmapped | Move to unmapped |
| *All files in `QRTrust/frontend/src/components/*`* | *(Same)* | frontend | Keep (Already correctly mapped) |
| *All files in `QRTrust/frontend/src/context/*`* | *(Same)* | frontend | Keep (Already correctly mapped) |
| *All files in `QRTrust/frontend/src/pages/*`* | *(Same)* | frontend | Keep (Already correctly mapped) |
| *All files in `QRTrust/backend/controllers/*`* | *(Same)* | backend | Keep (Already correctly mapped) |
| *All files in `QRTrust/backend/services/*`* | *(Same)* | backend | Keep (Already correctly mapped) |
| *All files in `_unmapped_reference/*`* | *(Same)* | unmapped | Keep |

*Note: All placeholder requirements (like `userRoutes.js`) and component extractions (like `RiskCard.jsx`) are already satisfied in the current codebase state.*

Please review this mapping. Let me know if you give the **OK** to proceed with the merges and path updates, followed by building/testing and generating the final ZIP.
