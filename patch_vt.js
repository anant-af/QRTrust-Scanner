const fs = require('fs');
const p = 'QRTrust/backend/services/analysisService.js';
let code = fs.readFileSync(p, 'utf8');

if (!code.includes('virustotalService')) {
  code = code.replace("const llmService = require('./llmService');", "const llmService = require('./llmService');\nconst { evaluateDomainVT } = require('./virustotalService');");
  
  const oldFunc = /const aiEvaluation = await llmService\.evaluateUrlRisk\(value\);[\s\S]*?inspection\.aiMalicious = true;\n    \}/;
  const newFunc = `const aiEvaluation = await llmService.evaluateUrlRisk(value);
    if (aiEvaluation.isMalicious) {
      inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', aiEvaluation.reason, 'CRITICAL'));
      inspection.aiMalicious = true;
    }
    
    if (inspection.hosts && inspection.hosts.length > 0) {
      const vtResult = await evaluateDomainVT(inspection.hosts[0]);
      if (vtResult.isMalicious) {
        inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', \`VirusTotal flagged domain \${inspection.hosts[0]} as malicious (\${vtResult.stats.malicious} engines).\`, 'CRITICAL'));
        inspection.aiMalicious = true; // Use the same override flag
      }
    }`;
    
  code = code.replace(oldFunc, newFunc);
  fs.writeFileSync(p, code, 'utf8');
}
