// =========================================================================
// AUTHENTICATION CONFIGURATION (Option 2 — Client-Side SHA-256 Gate)
// Place this file in the same folder as index.html.
//
// Default credentials:
//   Username: admin
//   Password: (configured via SHA-256 hash below)
//
// To generate a new SHA-256 password hash, open your browser DevTools
// Console on index.html and run:
//   APP_AUTH.hashPassword("your-new-password")
// =========================================================================
(function () {
  const AUTH_CONFIG = {
    enabled: true,
    sessionKey: "spectrum_explorer_auth_v1",
    title: "Spectrum Allocation Viewer",
    subtitle: "Sign in to access ITU RR (2024) & ICAO Doc 9718 data",
    logoText: "RF",
    logoImageUrl: "", // Optional: set to "./logo.png" or "./logo.svg" to use your own logo
    users: [
      {
        username: "admin",
        passwordHash: "7a4a0c0fa38b5563dbec764571e7be66db300cff930b0bea120424def9beb40d",
      },
    ],
  };

  // Pure-JS SHA-256 so hashing works on both HTTPS (GitHub Pages) and local file://
  function sha256(ascii) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }
    const mathPow = Math.pow;
    const maxWord = mathPow(2, 32);
    let result = "";
    const words = [];
    const asciiBitLength = ascii.length * 8;

    const hash = (sha256.h = sha256.h || []);
    const k = (sha256.k = sha256.k || []);
    let primeCounter = k.length;
    const isComposite = {};

    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }

    ascii += "\x80";
    while ((ascii.length % 64) - 56) ascii += "\x00";
    for (let i = 0; i < ascii.length; i++) {
      const j = ascii.charCodeAt(i);
      if (j >> 8) return "";
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;

    const h = hash.slice(0, 8);
    for (let j = 0; j < words.length; ) {
      const w = words.slice(j, (j += 16));
      const oldHash = h.slice(0);
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15], w2 = w[i - 2];
        const a = h[0], e = h[4];
        const temp1 =
          h[7] +
          (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
          ((e & h[5]) ^ (~e & h[6])) +
          k[i] +
          (w[i] =
            i < 16
              ? w[i]
              : (w[i - 16] +
                  (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                  w[i - 7] +
                  (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                0);
        const temp2 =
          (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
          ((a & h[1]) ^ (a & h[2]) ^ (h[1] & h[2]));
        h.unshift((temp1 + temp2) | 0);
        h[4] = (h[4] + temp1) | 0;
        h.pop();
      }
      for (let i = 0; i < 8; i++) h[i] = (h[i] + oldHash[i]) | 0;
    }

    for (let i = 0; i < 8; i++) {
      for (let j = 3; j + 1; j--) {
        const b = (h[i] >> (j * 8)) & 255;
        result += (b < 16 ? "0" : "") + b.toString(16);
      }
    }
    return result;
  }

  function hashPassword(plainText) {
    return sha256(String(plainText ?? ""));
  }

  function verify(username, password) {
    if (!AUTH_CONFIG.enabled) return true;
    const u = String(username ?? "").trim().toLowerCase();
    const h = hashPassword(password);
    return AUTH_CONFIG.users.some(
      (acct) => acct.username.trim().toLowerCase() === u && acct.passwordHash.toLowerCase() === h
    );
  }

  function isAuthenticated() {
    if (!AUTH_CONFIG.enabled) return true;
    try {
      return Boolean(sessionStorage.getItem(AUTH_CONFIG.sessionKey));
    } catch (_) {
      return false;
    }
  }

  function setAuthenticated(username) {
    try {
      sessionStorage.setItem(AUTH_CONFIG.sessionKey, String(username || "user"));
    } catch (_) {}
  }

  function logout() {
    try {
      sessionStorage.removeItem(AUTH_CONFIG.sessionKey);
    } catch (_) {}
  }

  window.APP_AUTH = {
    config: AUTH_CONFIG,
    verify,
    isAuthenticated,
    setAuthenticated,
    logout,
    hashPassword,
  };
})();
