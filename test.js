const http = require('http');

const data = JSON.stringify({ payload: 'https://q.me-qr.com/qj41lhwg' });

const options = {
  hostname: '127.0.0.1',
  port: 4000,
  path: '/api/scan/analyze',
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Content-Length': data.length
  }
};

const req = http.request(options, (res) => {
  let body = '';
  res.on('data', d => body += d);
  res.on('end', () => console.log(body));
});

req.on('error', console.error);
req.write(data);
req.end();
