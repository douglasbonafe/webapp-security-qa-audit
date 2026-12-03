import { createApp } from './app.js';

const mode = process.env.APP_MODE || 'fixed';
const defects = (process.env.APP_DEFECTS || '').split(',').map((d) => d.trim()).filter(Boolean);
const port = Number(process.env.PORT || 3000);
createApp({ mode, defects }).listen(port, '127.0.0.1', () => {
  console.log(`Chirp listening on http://127.0.0.1:${port} (APP_MODE=${mode}${mode === 'vulnerable' && defects.length ? `, APP_DEFECTS=${defects.join(',')}` : ''})`);
});
