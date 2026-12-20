const fs = require('fs');
const p = 'QRTrust/backend/services/analysisService.js';
let code = fs.readFileSync(p, 'utf8');

// Add require for heuristicService
if (!code.includes('heuristicService')) {
  code = code.replace("const { evaluateDomainVT } = require('./virustotalService');", "const { evaluateDomainVT } = require('./virustotalService');\nconst { evaluateUrlHeuristics } = require('./heuristicService');");
}

// Inject heuristic evaluation into analyzeUrlPayload
const regex = /const aiEvaluation = await llmService\.evaluateUrlRisk\(value\);/;

const replacement = `const heuristics = evaluateUrlHeuristics(value);
    if (heuristics.isMalicious) {
      inspection.evidence.push(makeEvidence('THREAT_INDICATOR', 'URL_INSPECTOR', \`Heuristic Pre-Filter: \${heuristics.reasons.join(', ')}\`, 'HIGH'));
      // We don't mark aiMalicious=true here so it doesn't force CRITICAL, but it adds HIGH risk evidence
    }

    const aiEvaluation = await llmService.evaluateUrlRisk(value);`;

if (!code.includes('evaluateUrlHeuristics(value)')) {
  code = code.replace(regex, replacement);
  fs.writeFileSync(p, code, 'utf8');
}
