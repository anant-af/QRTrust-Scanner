const https = require('https');

async function evaluateDomainVT(domain) {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey || !domain) return { isMalicious: false, stats: null };

  return new Promise((resolve) => {
    const options = {
      hostname: 'www.virustotal.com',
      port: 443,
      path: `/api/v3/domains/${encodeURIComponent(domain)}`,
      method: 'GET',
      headers: {
        'x-apikey': apiKey
      }
    };
    
    const req = https.request(options, res => {
      let chunks = [];
      res.on('data', d => chunks.push(d));
      res.on('end', () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString());
          if (body.data && body.data.attributes && body.data.attributes.last_analysis_stats) {
            const stats = body.data.attributes.last_analysis_stats;
            resolve({
              isMalicious: stats.malicious > 0,
              stats
            });
          } else {
            resolve({ isMalicious: false, stats: null });
          }
        } catch (e) {
          resolve({ isMalicious: false, stats: null });
        }
      });
    });
    
    req.on('error', () => resolve({ isMalicious: false, stats: null }));
    req.setTimeout(5000, () => {
      req.destroy();
      resolve({ isMalicious: false, stats: null });
    });
    req.end();
  });
}

module.exports = { evaluateDomainVT };
