const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database('./wanande.db');

db.all("PRAGMA table_info(designs)", (err, designs) => {
    if (err) return console.error('designs error:', err);
    console.log('=== designs table columns ===');
    console.log(JSON.stringify(designs, null, 2));

    db.all("PRAGMA table_info(users)", (err2, users) => {
        if (err2) return console.error('users error:', err2);
        console.log('=== users table columns ===');
        console.log(JSON.stringify(users, null, 2));

        db.all("SELECT * FROM designs", (err3, rows) => {
            if (err3) return console.error('select error:', err3);
            console.log('=== all rows in designs ===');
            console.log(JSON.stringify(rows, null, 2));
            db.close();
        });
    });
});