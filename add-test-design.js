const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database('./wanande.db');

const sql = `INSERT INTO designs (title, category, description, image_url, price, show_price)
             VALUES (?, ?, ?, ?, ?, ?)`;

const values = [
    'Modern Kitchen',
    'Kitchens',
    'A sleek modern kitchen with premium finishes.',
    'https://images.unsplash.com/photo-1556910103-1c02745aae4d',
    2500,
    1
];

db.run(sql, values, function (err) {
    if (err) {
        console.error('INSERT FAILED:', err.message);
    } else {
        console.log('INSERT SUCCESS — new design id =', this.lastID);
    }
    db.close();
});