const fs = require('fs');
const path = require('path');

const dir = 'QRTrust/frontend/src/services';
const files = fs.readdirSync(dir).filter(f => f.endsWith('.js'));

for (const file of files) {
  if (file === 'api.js') continue; // Don't modify api.js since its use of error.response is legit
  const fullPath = path.join(dir, file);
  let content = fs.readFileSync(fullPath, 'utf8');
  content = content.replace(/ \|\| !error\.response/g, '');
  fs.writeFileSync(fullPath, content);
}
