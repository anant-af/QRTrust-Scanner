const mongoose = require('mongoose');
const ThreatIndicator = require('./models/ThreatIndicator');

async function seed() {
  await mongoose.connect('mongodb://127.0.0.1:27017/qrtrust?replicaSet=rs0');
  
  const dummyUserId = new mongoose.Types.ObjectId();
  
  const threats = [
    {
      indicator: 'malicious.example.com',
      indicatorType: 'DOMAIN',
      provenance: 'Local Simulator',
      verification: 'VERIFIED',
      confidence: 'HIGH',
      status: 'ACTIVE',
      createdBy: dummyUserId,
      updatedBy: dummyUserId
    },
    {
      indicator: 'phishing.com',
      indicatorType: 'DOMAIN',
      provenance: 'Local Simulator',
      verification: 'VERIFIED',
      confidence: 'HIGH',
      status: 'ACTIVE',
      createdBy: dummyUserId,
      updatedBy: dummyUserId
    }
  ];
  
  for (const t of threats) {
    await ThreatIndicator.updateOne(
      { indicator: t.indicator },
      { $set: t },
      { upsert: true }
    );
  }
  
  console.log('Seeded threat indicators');
  mongoose.disconnect();
}
seed().catch(console.error);
