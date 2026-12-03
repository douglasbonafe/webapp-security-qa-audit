// Print the current TOTP code for the demo test secret (used in curl repro steps).
import { totp, TEST_TOTP_SECRET } from '../src/totp.js';

console.log(totp(process.argv[2] || TEST_TOTP_SECRET));
