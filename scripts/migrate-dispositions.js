import { MongoClient } from 'mongodb';
import dotenv from 'dotenv';

dotenv.config();

const URIS = [
  process.env.MONGO_URI,
  'mongodb://localhost:27017'
].filter(Boolean);

const DB_NAME = 'call-center';

async function connectClient() {
  for (const uri of URIS) {
    try {
      console.log('Attempting connection to:', uri.includes('localhost') ? 'localhost:27017' : 'Remote Mongo');
      const client = new MongoClient(uri, { serverSelectionTimeoutMS: 4000 });
      await client.connect();
      console.log('Connected successfully!');
      return client;
    } catch (e) {
      console.warn('Failed connecting to:', uri.includes('localhost') ? 'localhost' : 'Remote Mongo', e.message);
    }
  }
  throw new Error('Could not connect to any MongoDB instance.');
}

async function migrateDispositions() {
  let client;
  try {
    client = await connectClient();
    const db = client.db(DB_NAME);

    // 1. Update leads DISPOSITION
    const dcLeads = await db.collection('leads').updateMany(
      { DISPOSITION: 'DC' },
      { $set: { DISPOSITION: 'Disconnected' } }
    );
    console.log(`Updated ${dcLeads.modifiedCount} leads from DC to Disconnected.`);

    const dncLeads = await db.collection('leads').updateMany(
      { DISPOSITION: 'DNC' },
      { $set: { DISPOSITION: 'Do Not Call' } }
    );
    console.log(`Updated ${dncLeads.modifiedCount} leads from DNC to Do Not Call.`);

    // 2. Update leads history array
    const leadsWithHistory = await db.collection('leads').find({
      'history.disposition': { $in: ['DC', 'DNC'] }
    }).toArray();

    let updatedHistories = 0;
    for (const lead of leadsWithHistory) {
      if (Array.isArray(lead.history)) {
        let changed = false;
        const newHistory = lead.history.map(h => {
          if (h.disposition === 'DC') {
            changed = true;
            return { ...h, disposition: 'Disconnected' };
          }
          if (h.disposition === 'DNC') {
            changed = true;
            return { ...h, disposition: 'Do Not Call' };
          }
          return h;
        });

        if (changed) {
          await db.collection('leads').updateOne(
            { _id: lead._id },
            { $set: { history: newHistory } }
          );
          updatedHistories++;
        }
      }
    }
    console.log(`Updated history in ${updatedHistories} leads.`);

    // 3. Update user stats
    const users = await db.collection('users').find({}).toArray();
    let updatedUsers = 0;

    for (const user of users) {
      let changed = false;
      const updateDoc = {};

      if (user.stats) {
        const stats = { ...user.stats };
        if (stats.DC !== undefined) {
          stats.Disconnected = (stats.Disconnected || 0) + stats.DC;
          delete stats.DC;
          changed = true;
        }
        if (stats.DNC !== undefined) {
          stats['Do Not Call'] = (stats['Do Not Call'] || 0) + stats.DNC;
          delete stats.DNC;
          changed = true;
        }
        if (changed) updateDoc.stats = stats;
      }

      if (user.manualCallStats) {
        const manual = { ...user.manualCallStats };
        let manualChanged = false;
        if (manual.DC !== undefined) {
          manual.Disconnected = (manual.Disconnected || 0) + manual.DC;
          delete manual.DC;
          manualChanged = true;
        }
        if (manual.DNC !== undefined) {
          manual['Do Not Call'] = (manual['Do Not Call'] || 0) + manual.DNC;
          delete manual.DNC;
          manualChanged = true;
        }
        if (manualChanged) {
          updateDoc.manualCallStats = manual;
          changed = true;
        }
      }

      if (changed) {
        await db.collection('users').updateOne(
          { _id: user._id },
          { $set: updateDoc }
        );
        updatedUsers++;
      }
    }
    console.log(`Updated stats for ${updatedUsers} users.`);

    console.log('Migration completed successfully!');
  } catch (err) {
    console.error('Migration failed:', err);
  } finally {
    if (client) await client.close();
  }
}

migrateDispositions();
