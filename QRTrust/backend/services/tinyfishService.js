const https = require('https');
const config = require('../config');

async function fetchUrlContent(url) {
  const apiKey = config.tinyfishApiKey;
  if (!apiKey) return null;

  return new Promise((resolve, reject) => {
    const data = JSON.stringify({ urls: [url] });
    const options = {
      hostname: 'api.fetch.tinyfish.ai',
      port: 443,
      path: '/',
      method: 'POST',
      headers: {
        'X-API-Key': apiKey,
        'Content-Type': 'application/json',
        'Content-Length': data.length
      }
    };
    
    const req = https.request(options, res => {
      let chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        try {
          const result = JSON.parse(Buffer.concat(chunks).toString());
          if (result.results && result.results[0] && result.results[0].content) {
            resolve(result.results[0].content);
          } else {
            resolve(null);
          }
        } catch (e) {
          resolve(null);
        }
      });
    });
    
    req.on('error', () => resolve(null));
    req.setTimeout(10000, () => {
      req.destroy();
      resolve(null);
    });
    req.write(data);
    req.end();
  });
}

module.exports = { fetchUrlContent };
