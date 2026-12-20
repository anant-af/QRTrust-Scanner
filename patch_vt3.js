const fs = require('fs');
const p = 'QRTrust/backend/services/analysisService.js';
let code = fs.readFileSync(p, 'utf8');

const regex = /const aiEvaluation = await llmService\.evaluateUrlRisk\(value\);[\s\S]*?inspection\.aiMalicious = true;\r?\n\s*\}/;

const replacement = `const aiEvaluation = await llmService.evaluateUrlRisk(value);
    if (aiEvaluation.isMalicious) {
      inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', aiEvaluation.reason, 'CRITICAL'));
      inspection.aiMalicious = true;
    }
    
    if (inspection.hosts && inspection.hosts.length > 0) {
      const vtResult = await evaluateDomainVT(inspection.hosts[0]);
      if (vtResult.isMalicious) {
        inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', \`VirusTotal flagged domain \${inspection.hosts[0]} as malicious (\${vtResult.stats.malicious} engines).\`, 'CRITICAL'));
        inspection.aiMalicious = true;
      }
    }`;

code = code.replace(regex, replacement);
fs.writeFileSync(p, code, 'utf8');
