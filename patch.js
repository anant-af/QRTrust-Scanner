const fs = require('fs');
const p = 'QRTrust/backend/services/llmService.js';
let code = fs.readFileSync(p, 'utf8');

// Insert require
code = "const { fetchUrlContent } = require('./tinyfishService');\n" + code;

// Replace evaluateUrlRisk
const oldFunc = /async function evaluateUrlRisk\(url\) \{[\s\S]*?\} catch \(err\) \{[\s\S]*?return \{ isMalicious: false, reason: '' \};\n  \}\n\}/;
const newFunc = `async function evaluateUrlRisk(url) {
  if (!llmConfig().enabled) return { isMalicious: false, reason: '' };
  
  let pageContent = '';
  try {
    const fetched = await fetchUrlContent(url);
    if (fetched) {
      pageContent = "\\n\\nHere is the actual page content retrieved via TinyFish anti-bot browser:\\n" + fetched.substring(0, 4000);
    }
  } catch (e) {
    console.error('[tinyfish] Fetch failed:', e.message);
  }
  
  const systemPrompt = \`You are a cybersecurity expert analyzing URLs for phishing and malware.
Return ONLY a JSON object: {"isMalicious": boolean, "reason": "string"}.
Consider IP trackers, fake login pages, typosquatting, and suspicious shorteners as malicious.\`;

  const userMessage = \`Analyze this URL: \${url}\${pageContent}\`;
  
  try {
    const response = await callProvider(systemPrompt, userMessage);
    const text = response.substring(response.indexOf('{'), response.lastIndexOf('}') + 1);
    const parsed = JSON.parse(text);
    return {
      isMalicious: !!parsed.isMalicious,
      reason: parsed.reason || 'AI deemed the URL suspicious.'
    };
  } catch (err) {
    console.error('[llm] evaluateUrlRisk failed:', err.message);
    return { isMalicious: false, reason: '' };
  }
}`;

code = code.replace(oldFunc, newFunc);
fs.writeFileSync(p, code, 'utf8');
