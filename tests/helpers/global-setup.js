// Refuse to run against a server whose mode (or planted-defect set) differs
// from what was asked for, so a result can never come from the wrong build.
export default async function globalSetup(config) {
  const expectedMode = process.env.APP_MODE || 'fixed';
  const base = config.projects[0].use.baseURL;
  const body = await (await fetch(`${base}/healthz`)).json();
  if (body.mode !== expectedMode) throw new Error(`server reports mode=${body.mode}, expected ${expectedMode}`);
  const wanted = (process.env.APP_DEFECTS || '').split(',').map((d) => d.trim()).filter(Boolean);
  if (expectedMode === 'vulnerable' && wanted.length && body.defects.join(',') !== wanted.join(',')) {
    throw new Error(`server reports defects=${body.defects}, expected ${wanted}`);
  }
  if (expectedMode === 'fixed' && body.defects.length) throw new Error('fixed build reports active defects');
}
