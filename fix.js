const fs = require('fs');
const file = 'QRTrust/backend/services/analysisService.js';
let code = fs.readFileSync(file, 'utf8');
code = code.replace(/\\Heuristic Pre-Filter: \\/g, 'Heuristic Pre-Filter: ');
fs.writeFileSync(file, code);
