const mongoose = require('mongoose');

async function initiateRs() {
  try {
    console.log('Connecting to MongoDB directly...');
    const conn = await mongoose.createConnection('mongodb://127.0.0.1:27017', {
      serverSelectionTimeoutMS: 5000,
      directConnection: true
    }).asPromise();
    
    console.log('Running replSetInitiate...');
    const adminDb = conn.db.admin();
    const result = await adminDb.command({ replSetInitiate: { _id: 'rs0', members: [{ _id: 0, host: '127.0.0.1:27017' }] } });
    console.log('Result:', result);
    await conn.close();
  } catch (err) {
    if (err.codeName === 'AlreadyInitialized') {
      console.log('Replica set already initialized.');
    } else {
      console.error(err);
    }
    process.exit(0);
  }
}

initiateRs();
