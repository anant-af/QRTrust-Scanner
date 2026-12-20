const mongoose = require('mongoose');
const ThreatIndicator = require('./models/ThreatIndicator');
async function clean() {
  await mongoose.connect('mongodb://127.0.0.1:27017/qrtrust?replicaSet=rs0');
  await ThreatIndicator.deleteMany({ indicator: { $in: ['q.me-qr.com', 'tracker.iplocation.net'] } });
  mongoose.disconnect();
}
clean().catch(console.error);
