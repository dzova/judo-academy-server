// Jednokratni setup skript za subscription_source kolonu (Monthly / Annually / Promo code).
// Pokreni sa: railway run node add_subscription_source.js

const { Pool } = require('pg');

const connString = process.env.DATABASE_PUBLIC_URL || process.env.DATABASE_URL;
const pool = new Pool({ connectionString: connString });

(async () => {
  try {
    if (!connString) {
      console.error('GRESKA: ni DATABASE_PUBLIC_URL ni DATABASE_URL nisu postavljeni. Pokreni preko "railway run node add_subscription_source.js".');
      process.exit(1);
    }
    console.log('Koristim konekciju:', process.env.DATABASE_PUBLIC_URL ? 'DATABASE_PUBLIC_URL (javna)' : 'DATABASE_URL (interna)');

    console.log('Dodajem subscription_source kolonu (ako vec ne postoji)...');
    await pool.query(`
      ALTER TABLE users ADD COLUMN IF NOT EXISTS subscription_source VARCHAR(20);
    `);
    console.log('Kolona OK.');

    // Backfill (korisnikov zahtev, 29.09.2026): svi POSTOJECI premium nalozi su dodeljeni
    // preko promo koda, ne preko Play Billing-a - zato ovde nema potrebe da se razlikuje
    // monthly/annually retroaktivno. Novi nalozi ce od sada dobijati tacan izvor
    // ('monthly'/'annually'/'promo_code') direktno iz index.js write puteva.
    console.log('Backfill: postavljam subscription_source = \'promo_code\' za sve postojece premium naloge...');
    const result = await pool.query(`
      UPDATE users SET subscription_source = 'promo_code'
      WHERE subscription_tier = 'premium' AND subscription_source IS NULL;
    `);
    console.log('Azurirano redova:', result.rowCount);

    console.log('Gotovo — subscription_source je spremna za upotrebu.');
  } catch (err) {
    console.error('GRESKA:', err.message);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
})();
