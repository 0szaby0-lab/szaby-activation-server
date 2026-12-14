'use strict';

const { createApp } = require('./app');

async function main() {
  const { app } = await createApp();
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => {
    console.log(`[SZABY] Aktiváló szerver fut: http://localhost:${port}`);
    console.log(`[SZABY] Admin panel: http://localhost:${port}/admin`);
  });
}

main().catch((err) => {
  console.error('[SZABY] Indítási hiba:', err);
  process.exit(1);
});
