const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

// Change these to your preferred Ops credentials
const OPS_USERNAME = 'British the dude';
const OPS_PASSWORD = 'xyBcl4cKZNA';

(async () => {
    try {
        const hash = await bcrypt.hash(OPS_PASSWORD, 10);
        await pool.query('INSERT INTO ops_users (username, password) VALUES ($1, $2)', [OPS_USERNAME, hash]);
        console.log('✅ Ops user created successfully!');
        console.log('Username:', OPS_USERNAME);
        console.log('Password:', OPS_PASSWORD);
    } catch (e) {
        console.log('Note: If it says "duplicate key", the account already exists.');
        console.error(e.message);
    } finally {
        pool.end(); // Close the connection
    }
})();