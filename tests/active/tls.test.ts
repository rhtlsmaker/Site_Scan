import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runActiveScan } from '../../src/active/engine.js';

const key = `-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDKKgLKUQxILAsJ
DPJQjGJ9caApwEW/+g5mQmp0zviLsEw9oIGPRRvUVnFr4DlE4bDgpM5VdnaYaj+l
M7zGalh3x4tx6bsADfIg0BCZyDD7RsNqJfON3aSaExSDkk3TNyoCQtksJjvDIWni
6TfXl0+Az00a7gidFUCAV1Sj+Aq+TFnEGJ7iRCCIobfDjamFaNnCpdtsPDZE4T97
CY0Kf0DCO6iRdGyeMLH64SW6tDftQGDPXqvwGJZ2cg73mZcUiuhtQvKwfevg9QKg
CwhW0nSL8+TFRAaxw50yZubDiut3bL6YtcK63UzKZ13XSo1U5v4/skZhcljzafNX
uZBOIKLlAgMBAAECggEBAIMfan3kwY2SG3o8TnJWC4+HgjVyQws4WdyTmU6361dW
+qxCDaZqUZmQk7I/VYXKyJl762RdGKDU0QEKpJcg5M6Tu2sgCS0I3pHPweSshrCD
/j077lOGfbt9QqHv49BqCDI9P3S2O67dXjtRvulzd5p5Wm5sE2QnI5XajshnGjjA
TycJTAWnHMHD07sd5QYcEP3fJ8HljNEpyDLpZE/3UxuU74BqcWXneor5tN65ZlL9
na3egL7Q2paDkpwp7Wm+Cgk2egmIE/gxA6YDA0a95NJdEUi9yzhe/jgLpufl+SHa
wPNYGQLyDHi6PqbcqMwOy3rAcCd8yXdD85BY2GRH1AUCgYEA8MhOGeOJxepBWcyx
wIx1tBgRzQnWo/mGy55o1vL8Byhx3tJpVe1ou8NbfVb8iUxfuVGvdIR2OClbQQDw
ooIu9D5BelQursayFFKCEnC+EE0IoOvf4oX66hvdDl79FzQPCP4DJGQoVRCBnLHn
G0pH4Hz6V5xS7HcWoI230DiwAW8CgYEA1vDjOT5tcZbf9qwOKtKm5SpSTepxrCac
vAUKncPA2mpDnhMhXHEFb+lcMACe/UxpbZZdG4c1NRrRZ/YdXhar7zm9p6ZFiIoN
SHdT0mvktS/nzd/2F3l6vYNIPG4KTYKJgac+DNcHXAhqPfNQsX8kXJWdv00CdjAJ
FaiV1w8YzusCgYA02MHLjNVASxnsy7B3wlxTGrVNe0tQ0gNzzWDVTJ9kMsxLS4Mz
CNhj3YzHBcCHoeugkP0hZbFMwkb1DW/DOy9zC/bzEmbslU+ghjtmMLiGe2HZb+vD
nARmPZdXACIsZZCnOJkX86Omh+jqq2E97B+6dbO8ZuMMY1bkBjbBzK9UoQKBgQCI
rKo/9zNOnFqTlvp3PnXDmPK2+tIHXpIheK80fIpAGHwgoxd+mZuUevYUzABNHu6X
MZrI62Po/cGUcspfztjLiJLRbQgf93DU2JPjZJoMoIaswbHRYXyrzzP6wRoqCUx4
tijdr0nNusgb1oFELI2plbW2NDjRgF/2drm5A6+JuwKBgE80WNMkHkAzazE6+IEz
ujueL5WUh8MTD6rgkeTJi7Ltcf5HIdIliXlk+G0ZkA17vV0QpDupzvCH3NNMFDes
nkJ8Jjsv8atY/Sl/UlN7m+RJJI1XdZm0/aCJSdicqBmF6JJuv5/2GxtKvHbcu44V
u9vJudyx25RMR4AJwuUVxuaB
-----END PRIVATE KEY-----`;

const cert = `-----BEGIN CERTIFICATE-----
MIICyDCCAbCgAwIBAgIIGPm3BvKdopAwDQYJKoZIhvcNAQELBQAwFDESMBAGA1UEAxMJbG9jYWxo
b3N0MB4XDTI2MTIwNDA5MDc1NVoXDTI2MTIwNzA5MDc1NVowFDESMBAGA1UEAxMJbG9jYWxob3N0
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyioCylEMSCwLCQzyUIxifXGgKcBFv/oO
ZkJqdM74i7BMPaCBj0Ub1FZxa+A5ROGw4KTOVXZ2mGo/pTO8xmpYd8eLcem7AA3yINAQmcgw+0bD
aiXzjd2kmhMUg5JN0zcqAkLZLCY7wyFp4uk315dPgM9NGu4InRVAgFdUo/gKvkxZxBie4kQgiKG3
w42phWjZwqXbbDw2ROE/ewmNCn9AwjuokXRsnjCx+uElurQ37UBgz16r8BiWdnIO95mXFIrobULy
sH3r4PUCoAsIVtJ0i/PkxUQGscOdMmbmw4rrd2y+mLXCut1Mymdd10qNVOb+P7JGYXJY82nzV7mQ
TiCi5QIDAQABox4wHDAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDQYJKoZIhvcNAQELBQAD
ggEBAEdp4klqok1tTTMrheOk9VA6TkKW1D5hh+1f+HnmItAfYIkOFQE48CLKG7BjC42qs8MGs0+u
i+tZ9he/xyeb94dkeR9NsnGcfjefBoaKGlQyXde/ZUVGHdqriB1IE78/38PvjrgKxX6AdGyH2E9L
B0ZYVohF9QYS7r5aZTD+qI+LI9s+OjL2dhD/S4PQ11/Q2aBmkaAFcCtQ2tlEBRkJpXnOlK5wTWVW
YXVD+AYF3smn4P8WP4A4x9AuMTbtdhqBJ09cCO8UEvohMBdrKEducRAvzdEUGa1W2d0gVSGTDq4y
DJcswYa0+MXh9fwfptgbdU576Syb8EltNoaKUdD7USU=
-----END CERTIFICATE-----`;

let server: https.Server;
let baseUrl: string;

beforeAll(async () => {
  server = https.createServer({ key, cert }, (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><title>TLS fixture</title></html>');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  const closing = new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  server.closeAllConnections();
  await closing;
});

describe('TLS certificate probe', () => {
  it('captures negotiated details and reports self-signed/expiry findings', async () => {
    const result = await runActiveScan({
      targetUrl: baseUrl,
      allowPrivateHosts: true,
      probes: ['tls-certificate'],
      maxRequests: 20,
      rateLimitMs: 0,
      timeoutMs: 3000,
    });
    expect(result.errors).toEqual([]);
    const evidence = result.findings.map((finding) => `${finding.title} ${finding.description} ${finding.responseEvidence}`).join('\n');
    expect(result.findings.length).toBeGreaterThan(0);
    expect(evidence).toMatch(/self-signed|expired|expiring/i);
    expect(evidence).toMatch(/TLS|cipher|localhost/i);

    const budgetExhausted = await runActiveScan({
      targetUrl: baseUrl,
      allowPrivateHosts: true,
      probes: ['tls-certificate'],
      maxRequests: 1,
      rateLimitMs: 0,
      timeoutMs: 3000,
    });
    expect(budgetExhausted.requestsUsed).toBe(1);
    expect(budgetExhausted.budgetExhausted).toBe(true);
  });
});
