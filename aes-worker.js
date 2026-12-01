const AES_KEY_B64 = "kw63Ew8vpM3RpFVDKRetIXGCYPuhia9hjROytJSyAy0=";
const AES_IV_B64 = "MTIzNDU2Nzg5MDEyMzQ1Ng==";

function getAESParameters() {
    if (typeof CryptoJS === "undefined") {
        throw new Error(
            "CryptoJS is not loaded. Check your CryptoJS CDN script."
        );
    }

    const key = CryptoJS.enc.Base64.parse(AES_KEY_B64);
    const iv = CryptoJS.enc.Base64.parse(AES_IV_B64);

    if (key.sigBytes !== 32) {
        throw new Error("AES key must be 256 bits (32 bytes).");
    }

    if (iv.sigBytes !== 16) {
        throw new Error("AES-CBC IV must be 128 bits (16 bytes).");
    }

    return { key, iv };
}

// ==========================================================
// ENCRYPTION
// ==========================================================

function encryptPayload(jsonString) {
    const { key, iv } = getAESParameters();

    const encrypted = CryptoJS.AES.encrypt(
        CryptoJS.enc.Utf8.parse(jsonString),
        key,
        {
            iv: iv,
            mode: CryptoJS.mode.CBC,
            padding: CryptoJS.pad.Pkcs7
        }
    );

    const base64Ciphertext =
        encrypted.ciphertext.toString(CryptoJS.enc.Base64);

    // Preserve the original URL-encoded Base64 format.
    return encodeURIComponent(base64Ciphertext);
}

// ==========================================================
// CIPHERTEXT NORMALIZATION
// ==========================================================

function normalizeCiphertext(input) {
    let value = input.trim();

    // Support URL-encoded Base64.
    if (value.includes("%")) {
        try {
            value = decodeURIComponent(value);
        } catch {
            throw new Error("Invalid URL-encoded ciphertext.");
        }
    }

    // Remove whitespace and line breaks.
    return value.replace(/\s+/g, "");
}

// ==========================================================
// DECRYPTION
// ==========================================================

function decryptCiphertext(input) {
    const { key, iv } = getAESParameters();

    const base64 = normalizeCiphertext(input);

    if (!base64) {
        throw new Error("Please enter encrypted ciphertext.");
    }

    // Validate Base64 characters.
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) {
        throw new Error(
            "Invalid ciphertext. Expected Base64 or URL-encoded Base64."
        );
    }

    const ciphertext = CryptoJS.enc.Base64.parse(base64);

    if (!ciphertext.sigBytes || ciphertext.sigBytes % 16 !== 0) {
        throw new Error(
            "Invalid AES ciphertext length. Check the input."
        );
    }

    const decrypted = CryptoJS.AES.decrypt(
        { ciphertext: ciphertext },
        key,
        {
            iv: iv,
            mode: CryptoJS.mode.CBC,
            padding: CryptoJS.pad.Pkcs7
        }
    );

    let plaintext;

    try {
        plaintext = decrypted.toString(CryptoJS.enc.Utf8);
    } catch {
        throw new Error(
            "Decryption failed. Check the AES key and IV."
        );
    }

    if (!plaintext) {
        throw new Error(
            "Unable to decrypt. The key, IV or ciphertext may be incorrect."
        );
    }

    try {
        return JSON.parse(plaintext);
    } catch {
        throw new Error(
            "Decryption completed, but the decrypted content is not valid JSON."
        );
    }
}


const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
async function transform(input, encrypt) {
    if (!self.crypto?.subtle) {
        if (typeof CryptoJS === 'undefined') importScripts('https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.2.0/crypto-js.min.js');
        return encrypt ? encryptPayload(input) : decryptCiphertext(input);
    }
    const key = await crypto.subtle.importKey('raw', bytes(AES_KEY_B64), 'AES-CBC', false, ['encrypt','decrypt']);
    const algorithm = {name:'AES-CBC', iv:bytes(AES_IV_B64)};
    if (encrypt) {
        const result = new Uint8Array(await crypto.subtle.encrypt(algorithm,key,new TextEncoder().encode(input)));
        const chunks = [];
        for(let i=0;i<result.length;i+=32768) chunks.push(String.fromCharCode(...result.subarray(i,i+32768)));
        return encodeURIComponent(btoa(chunks.join('')));
    }
    const normalized = normalizeCiphertext(input);
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) throw new Error('Invalid Base64 ciphertext.');
    const result = await crypto.subtle.decrypt(algorithm,key,bytes(normalized));
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(result));
}
let parsed, fullOutput = "", offsets;
self.onmessage = async ({data}) => {
    try {
        if (data.action === 'search') {
            const q = data.query;
            let pos = fullOutput.indexOf(q, data.start || 0);
            if (pos < 0 && data.start) pos = fullOutput.indexOf(q);
            let lo = 0, hi = offsets.length;
            while (lo + 1 < hi) { const mid = (lo + hi) >>> 1; if (offsets[mid] <= pos) lo = mid; else hi = mid; }
            self.postMessage({search: true, pos, row: lo}); return;
        }
        let operation = 'decrypt', output;
        if (data.action === 'format') {
            output = JSON.stringify(parsed,null,data.minified ? 0 : 2);
        } else {
            const input = data.input.trim();
            let obj, valid = false;
            try { obj = JSON.parse(input); valid = true; } catch {}
            if (valid) { operation = 'encrypt'; parsed = undefined; output = await transform(JSON.stringify(obj),true); }
            else { parsed = await transform(input,false); output = JSON.stringify(parsed,null,2); }
        }
        fullOutput = output;
        // Long logical lines are displayed in bounded segments, without changing output.
        const starts = [0]; let lines = 1, segment = 0;
        for (let i=0;i<output.length;i++) {
            if (output.charCodeAt(i)===10) { lines++; starts.push(i+1); segment=0; }
            else if (++segment >= 4096 && i+1 < output.length && output.charCodeAt(i+1)!==10) {
                const c=output.charCodeAt(i); if(c>=0xD800 && c<=0xDBFF) continue;
                starts.push(i+1); segment=0;
            }
        }
        offsets = Uint32Array.from(starts);
        self.postMessage({operation,output,lines,offsets:offsets.slice(),size:new Blob([output]).size});
    } catch(error) { self.postMessage({error:error.message || 'Processing failed'}); }
};
