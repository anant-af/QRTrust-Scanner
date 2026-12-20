const fs = require('fs');
const p = 'QRTrust/backend/services/analysisService.js';
let code = fs.readFileSync(p, 'utf8');

const target = `    if (aiEvaluation.isMalicious) {
      inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', aiEvaluation.reason, 'CRITICAL'));
      // Force a 80-point penalty by faking a dangerousRedirect signal or injecting a threat match
      // Actually, setting dangerousRedirect adds +60.
      // Let's pass aiSuspicious so we can inject a threat match in analyze().
      inspection.aiMalicious = true;
    }`;

const replacement = `    if (aiEvaluation.isMalicious) {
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

code = code.replace(target, replacement);
fs.writeFileSync(p, code, 'utf8');
