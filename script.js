/* ==========================================================
   AES Studio — Bidirectional Encryptor / Decryptor
   AES-256-CBC | PKCS7 | URL-encoded Base64
   ========================================================== */

// Original encryption parameters — preserved.
// DOM Elements
const payloadInput = document.getElementById("payload");
const charCount = document.getElementById("charCount");
const inputHint = document.getElementById("inputHint");
const dropZone = document.getElementById("dropZone");

const decryptBtn = document.getElementById("decryptBtn");
const clearBtn = document.getElementById("clearBtn");
const pasteBtn = document.getElementById("pasteBtn");

const copyBtn = document.getElementById("copyBtn");
const copyIcon = document.getElementById("copyIcon");
const copyBtnText = document.getElementById("copyBtnText");
const formatBtn = document.getElementById("formatBtn");
const downloadBtn = document.getElementById("downloadBtn");

const outputTag = document.getElementById("outputTag");
const outputMeta = document.getElementById("outputMeta");
const outputFormatTag = document.getElementById("outputFormatTag");

const emptyState = document.getElementById("emptyState");
const codeView = document.getElementById("codeView");
const outputPre = document.getElementById("output");
const outputCode = document.getElementById("outputCode");
const lineGutter = document.getElementById("lineGutter");

const errorBanner = document.getElementById("errorBanner");
const errorMessage = document.getElementById("errorMessage");
const statusToast = document.getElementById("status");

const themeToggle = document.getElementById("themeToggle");
const themeLabel = document.getElementById("themeLabel");

const pasteModal = document.getElementById("pasteModal");
const closePasteModalBtn = document.getElementById("closePasteModalBtn");
const cancelPasteModalBtn = document.getElementById("cancelPasteModalBtn");
const applyPasteModalBtn = document.getElementById("applyPasteModalBtn");
const applyAndDecryptBtn = document.getElementById("applyAndDecryptBtn");
const modalPasteInput = document.getElementById("modalPasteInput");
const modalCharCount = document.getElementById("modalCharCount");
const modalFormatBadge = document.getElementById("modalFormatBadge");

// Application state
let rawOutput = "";
let parsedJsonObject = null;
let lastOperation = "";
let isMinified = false;
let toastTimeout = null;

// ==========================================================
// TOAST
// ==========================================================

function showToast(message, type = "success") {
    if (!statusToast) return;

    clearTimeout(toastTimeout);

    statusToast.textContent = message;
    statusToast.className = `toast-notification active ${type}`;

    toastTimeout = setTimeout(() => {
        statusToast.classList.remove("active");
    }, 2800);
}

// ==========================================================
// INPUT STATS
// ==========================================================

function updateInputStats() {
    if (!payloadInput) return;

    const value = payloadInput.value;
    const count = value.length;

    if (charCount) {
        charCount.textContent =
            `${count.toLocaleString()} character${count === 1 ? "" : "s"}`;
    }

    if (!inputHint) return;

    if (!value.trim()) {
        inputHint.textContent = "JSON or URL-encoded Base64";
        return;
    }

    if (count > 100000) {
        inputHint.textContent = "Large input — format detected during processing";
        return;
    }
    try {
        JSON.parse(value);

        inputHint.textContent =
            "Valid JSON detected — ready to encrypt";

    } catch {
        inputHint.textContent =
            "Ciphertext detected as candidate — ready to decrypt";
    }
}

// ==========================================================
// AES KEY AND IV
// ==========================================================

function escapeHtml(value) {
    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function highlightJson(json) {
    const escaped = json;

    return escaped.replace(
        /("(?:\\.|[^"\\])*"(?=\s*:))|("(?:\\.|[^"\\])*")|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\],:]/g,

        (match, key, stringValue, booleanOrNull) => {
            if (key) {
                return `<span class="json-key">${escapeHtml(key)}</span>`;
            }

            if (stringValue) {
                return `<span class="json-string">${escapeHtml(stringValue)}</span>`;
            }

            if (booleanOrNull === "true" ||
                booleanOrNull === "false") {
                return `<span class="json-boolean">${match}</span>`;
            }

            if (booleanOrNull === "null") {
                return `<span class="json-null">${match}</span>`;
            }

            if (/^[{}\[\],:]$/.test(match)) {
                return `<span class="json-punct">${match}</span>`;
            }

            return `<span class="json-number">${match}</span>`;
        }
    );
}

// ==========================================================
// LINE GUTTER
// ==========================================================

let viewOffsets = new Uint32Array(), frame = 0, searchPosition = 0, searchPending = false;
const rowHeight = 22;
const searchInput = document.getElementById('outputSearch');
const lineInput = document.getElementById('outputLine');
const navStatus = document.getElementById('navStatus');
const nav = document.getElementById('outputNav');
function resetView() {
    viewOffsets = new Uint32Array(); outputCode.replaceChildren(); lineGutter.replaceChildren();
    nav.hidden = true; searchPosition = 0; searchPending = false; navStatus.textContent = '';
}
function renderWindow() {
    frame = 0;
    if (!viewOffsets.length) return;
    const first = Math.max(0, Math.floor(outputPre.scrollTop / rowHeight)-8);
    const end = Math.min(viewOffsets.length, first + Math.ceil(outputPre.clientHeight / rowHeight)+18);
    const top = first*rowHeight;
    outputCode.style.transform = `translateY(${top}px)`;
    const fragment = document.createDocumentFragment();
    for(let i=first;i<end;i++) {
        const row = document.createElement('div'); row.className='virtual-row';
        const number = document.createElement('span'); number.className='virtual-number'; number.textContent=i+1;
        const content = document.createElement('span'); content.className='virtual-content';
        const text = rawOutput.slice(viewOffsets[i],viewOffsets[i+1] ?? rawOutput.length).replace(/\n$/, '');
        if(lastOperation==='decrypt' && text.length<2000) content.innerHTML=highlightJson(text);
        else content.textContent=text;
        row.append(number,content); fragment.append(row);
    }
    outputCode.replaceChildren(fragment);
}
function scheduleWindow() { if(!frame) frame=requestAnimationFrame(renderWindow); }
function initView(result) {
    viewOffsets=result.offsets; searchPosition=0; searchPending=false; navStatus.textContent='';
    nav.hidden=false; lineInput.max=viewOffsets.length;
    lineInput.placeholder='Row 1–'+viewOffsets.length;
    lineGutter.style.height=(viewOffsets.length*rowHeight)+'px';
    outputPre.scrollTop=0; outputPre.scrollLeft=0; scheduleWindow();
}
function goRow(row) {
    if(!viewOffsets.length) return;
    row=Math.max(0,Math.min(viewOffsets.length-1,row));
    outputPre.scrollTop=row*rowHeight; scheduleWindow();
    navStatus.textContent='Row '+(row+1).toLocaleString();
}
document.getElementById('goLine').onclick=()=>{if(!busy && Number.isInteger(lineInput.valueAsNumber)) goRow(lineInput.valueAsNumber-1);};
document.getElementById('findOutput').onclick=()=>{
    if(busy || searchPending || !worker || !searchInput.value) return;
    searchPending=true; worker.postMessage({action:'search',query:searchInput.value,start:searchPosition});
};
searchInput.addEventListener('input',()=>{searchPosition=0;});
searchInput.addEventListener('keydown',e=>{if(e.key==='Enter') document.getElementById('findOutput').click();});
lineInput.addEventListener('keydown',e=>{if(e.key==='Enter') document.getElementById('goLine').click();});
new ResizeObserver(scheduleWindow).observe(outputPre);

// ==========================================================
// OUTPUT RENDERING — DECRYPTED JSON
// ==========================================================

function renderDecryptedOutput(jsonString, result) {
    rawOutput = jsonString;
    lastOperation = "decrypt";

    initView(result);

    if (emptyState) emptyState.style.display = "none";
    if (errorBanner) errorBanner.style.display = "none";
    if (codeView) codeView.style.display = "flex";

    if (copyBtn) copyBtn.disabled = false;
    if (downloadBtn) downloadBtn.disabled = false;
    if (formatBtn) formatBtn.disabled = false;

    if (outputTag) {
        outputTag.textContent = "DECRYPTED";
        outputTag.className = "badge badge-success";
    }

    const lines = result.lines;
    const size = (result.size / 1024).toFixed(2);

    if (outputMeta) {
        outputMeta.textContent =
            `${lines.toLocaleString()} lines · ${size} KB · Valid JSON · Full output`;
    }

    if (outputFormatTag) {
        outputFormatTag.textContent = "JSON";
    }

    if (copyBtnText) {
        copyBtnText.textContent = "Copy JSON";
    }

    if (formatBtn) {
        const span = formatBtn.querySelector("span");
        if (span) span.textContent = isMinified ? "Prettify" : "Minify";
    }
}

// ==========================================================
// OUTPUT RENDERING — ENCRYPTED TEXT
// ==========================================================

function renderEncryptedOutput(ciphertext, result) {
    rawOutput = ciphertext;
    lastOperation = "encrypt";

    parsedJsonObject = null;
    isMinified = false;

    initView(result);

    if (emptyState) emptyState.style.display = "none";
    if (errorBanner) errorBanner.style.display = "none";
    if (codeView) codeView.style.display = "flex";

    if (copyBtn) copyBtn.disabled = false;
    if (downloadBtn) downloadBtn.disabled = false;
    if (formatBtn) formatBtn.disabled = true;

    if (outputTag) {
        outputTag.textContent = "ENCRYPTED";
        outputTag.className = "badge badge-success";
    }

    const size = (result.size / 1024).toFixed(2);

    if (outputMeta) {
        outputMeta.textContent =
            `Encrypted successfully · ${size} KB · Full output`;
    }

    if (outputFormatTag) {
        outputFormatTag.textContent = "AES CIPHERTEXT";
    }

    if (copyBtnText) {
        copyBtnText.textContent = "Copy Ciphertext";
    }

    showToast("JSON encrypted successfully!", "success");
}

// ==========================================================
// RESET OUTPUT
// ==========================================================

function resetOutput() {
    resetView();
    rawOutput = "";
    parsedJsonObject = null;
    lastOperation = "";
    isMinified = false;

    if (emptyState) emptyState.style.display = "flex";
    if (codeView) codeView.style.display = "none";
    if (errorBanner) errorBanner.style.display = "none";

    if (outputTag) {
        outputTag.textContent = "AWAITING";
        outputTag.className = "badge";
    }

    if (outputMeta) {
        outputMeta.textContent = "Waiting for input";
    }

    if (outputFormatTag) {
        outputFormatTag.textContent = "JSON / TEXT";
    }

    if (copyBtn) copyBtn.disabled = true;
    if (downloadBtn) downloadBtn.disabled = true;
    if (formatBtn) formatBtn.disabled = true;

    resetCopyButton();
}

// ==========================================================
// ERROR HANDLING
// ==========================================================

function showError(message) {
    resetView();
    rawOutput = "";
    parsedJsonObject = null;
    lastOperation = "";

    if (emptyState) emptyState.style.display = "none";
    if (codeView) codeView.style.display = "none";
    if (errorBanner) errorBanner.style.display = "block";

    if (errorMessage) {
        errorMessage.textContent = message;
    }

    if (outputTag) {
        outputTag.textContent = "ERROR";
        outputTag.className = "badge";
    }

    if (outputMeta) {
        outputMeta.textContent = "Processing failed";
    }

    if (copyBtn) copyBtn.disabled = true;
    if (downloadBtn) downloadBtn.disabled = true;
    if (formatBtn) formatBtn.disabled = true;

    showToast(message, "error");
}

// ==========================================================
// AUTOMATIC ENCRYPT / DECRYPT PROCESSOR
// ==========================================================

let worker = null;
let busy = false;
const originalButtonContent = decryptBtn.innerHTML;
function setBusy(value) {
    busy = value;
    decryptBtn.disabled = value;
    decryptBtn.innerHTML = value ? '<span>Processing… (Clear to cancel)</span>' : originalButtonContent;
    formatBtn.disabled = value || lastOperation !== 'decrypt';
    copyBtn.disabled = value || !rawOutput;
    downloadBtn.disabled = value || !rawOutput;
}
function stopWorker() {
    if (worker) worker.terminate();
    worker = null;
    setBusy(false);
}
function runJob(data) {
    if (busy || searchPending) return;
    setBusy(true);
    const start = performance.now();
    try {
        if (!worker) worker = new Worker('aes-worker.js');
        worker.onmessage = ({data: result}) => {
            if (result.search) { searchPending=false; if(result.pos<0) navStatus.textContent="Not found"; else { searchPosition=result.pos+1; goRow(result.row); } return; }
            if (result.error) { stopWorker(); showError(result.error); return; }
            if (result.operation === 'encrypt') renderEncryptedOutput(result.output, result);
            else renderDecryptedOutput(result.output, result);
            setBusy(false);
            showToast(`Completed in ${Math.round(performance.now()-start)}ms`, 'success');
        };
        worker.onerror = event => { stopWorker(); showError(event.message || 'Worker failed. Serve the app over localhost or HTTPS.'); };
        worker.postMessage(data);
    } catch(error) { stopWorker(); showError(error.message); }
}
function processPayload() {
    if (busy) return;
    const input = payloadInput.value;
    if (!input.trim()) { showToast('Please enter JSON or encrypted ciphertext.', 'error'); return; }
    isMinified = false;
    runJob({action:'process',input});
}
function togglePrettify() {
    if (busy || searchPending || lastOperation !== 'decrypt') return;
    isMinified = !isMinified;
    runJob({action:'format',minified:isMinified});
}

// ==========================================================
// COPY OUTPUT
// ==========================================================

function resetCopyButton() {
    if (!copyIcon || !copyBtnText) return;

    copyIcon.innerHTML = `
        <rect x="9" y="9" width="13" height="13" rx="2"></rect>
        <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
    `;

    copyBtnText.textContent =
        lastOperation === "encrypt"
            ? "Copy Ciphertext"
            : "Copy JSON";
}

async function copyOutput() {
    if (!rawOutput) return;

    try {
        await navigator.clipboard.writeText(rawOutput);

    } catch {
        // Fallback for browsers where Clipboard API is unavailable.
        const textarea = document.createElement("textarea");

        textarea.value = rawOutput;
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";

        document.body.appendChild(textarea);

        textarea.select();
        document.execCommand("copy");

        textarea.remove();
    }

    if (copyIcon) {
        copyIcon.innerHTML =
            '<polyline points="20 6 9 17 4 12"></polyline>';
    }

    if (copyBtnText) {
        copyBtnText.textContent = "Copied!";
    }

    showToast(
        lastOperation === "encrypt"
            ? "Encrypted ciphertext copied!"
            : "Decrypted JSON copied!",
        "success"
    );

    setTimeout(resetCopyButton, 2000);
}

// ==========================================================
// DOWNLOAD OUTPUT
// ==========================================================

function downloadOutput() {
    if (!rawOutput) return;

    const encrypted = lastOperation === "encrypt";

    const blob = new Blob(
        [rawOutput],
        {
            type: encrypted
                ? "text/plain;charset=utf-8"
                : "application/json;charset=utf-8"
        }
    );

    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");

    anchor.href = url;

    anchor.download = encrypted
        ? `encrypted-payload-${Date.now()}.txt`
        : `decrypted-payload-${Date.now()}.json`;

    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);

    showToast(
        encrypted
            ? "Encrypted payload downloaded"
            : "Decrypted JSON downloaded",
        "success"
    );
}

// ==========================================================
// CLEAR WORKSPACE
// ==========================================================

function clearWorkspace() {
    stopWorker();
    outputCode.textContent = "";
    lineGutter.textContent = "";
    if (payloadInput) {
        payloadInput.value = "";
    }

    updateInputStats();
    resetOutput();

    showToast("Workspace cleared", "success");

    if (payloadInput) {
        payloadInput.focus();
    }
}

// ==========================================================
// PASTE MODAL
// ==========================================================

function openPasteModal() {
    if (!pasteModal || !modalPasteInput) return;

    modalPasteInput.value = "";

    if (modalCharCount) {
        modalCharCount.textContent = "0 characters";
    }

    if (modalFormatBadge) {
        modalFormatBadge.textContent = "Awaiting paste";
        modalFormatBadge.className = "modal-meta-badge";
    }

    if (applyPasteModalBtn) {
        applyPasteModalBtn.disabled = true;
    }

    if (applyAndDecryptBtn) {
        applyAndDecryptBtn.disabled = true;
    }

    pasteModal.style.display = "flex";

    void pasteModal.offsetWidth;

    pasteModal.classList.add("active");
    pasteModal.setAttribute("aria-hidden", "false");

    document.body.classList.add("modal-open");

    setTimeout(() => modalPasteInput.focus(), 120);
}

function closePasteModal() {
    if (!pasteModal) return;

    pasteModal.classList.remove("active");
    pasteModal.setAttribute("aria-hidden", "true");

    document.body.classList.remove("modal-open");

    setTimeout(() => {
        pasteModal.style.display = "none";
    }, 220);
}

function updateModalStats() {
    if (!modalPasteInput) return;

    const value = modalPasteInput.value;
    const count = value.length;

    if (modalCharCount) {
        modalCharCount.textContent =
            `${count.toLocaleString()} character${count === 1 ? "" : "s"}`;
    }

    const hasContent = count > 0;

    if (applyPasteModalBtn) {
        applyPasteModalBtn.disabled = !hasContent;
    }

    if (applyAndDecryptBtn) {
        applyAndDecryptBtn.disabled = !hasContent;
    }

    if (!modalFormatBadge) return;

    if (!hasContent) {
        modalFormatBadge.textContent = "Awaiting paste";
        modalFormatBadge.className = "modal-meta-badge";
        return;
    }

    if (count > 100000) {
        modalFormatBadge.textContent = "Large input — auto detect";
        return;
    }
    try {
        JSON.parse(value);

        modalFormatBadge.textContent = "JSON — Encrypt";
        modalFormatBadge.className =
            "modal-meta-badge badge-success";

    } catch {
        modalFormatBadge.textContent = "Ciphertext — Decrypt";
        modalFormatBadge.className =
            "modal-meta-badge badge-accent";
    }
}

function applyModalPaste(autoProcess = false) {
    if (!modalPasteInput || !payloadInput) return;

    const value = modalPasteInput.value.trim();

    if (!value) {
        showToast("Please paste your input first.", "error");
        modalPasteInput.focus();
        return;
    }

    payloadInput.value = value;

    updateInputStats();
    closePasteModal();

    if (autoProcess) {
        processPayload();
    } else {
        showToast("Input pasted successfully.", "success");
        payloadInput.focus();
    }
}

// ==========================================================
// CLIPBOARD PASTE
// ==========================================================

async function pasteFromClipboard() {
    if (navigator.clipboard &&
        typeof navigator.clipboard.readText === "function") {

        try {
            const text = await navigator.clipboard.readText();

            if (text && text.trim()) {
                payloadInput.value = text.trim();

                updateInputStats();

                showToast("Pasted from clipboard.", "success");

                payloadInput.focus();
                return;
            }

            showToast("Clipboard is empty.", "error");
            return;

        } catch (error) {
            console.warn("Clipboard access unavailable:", error);
        }
    }

    openPasteModal();
}

// ==========================================================
// THEME
// ==========================================================

function applyTheme(theme) {
    const isDark = theme === "dark";

    document.documentElement.dataset.theme = theme;

    if (themeToggle) {
        themeToggle.setAttribute(
            "aria-pressed",
            String(isDark)
        );

        themeToggle.setAttribute(
            "aria-label",
            isDark
                ? "Switch to light mode"
                : "Switch to dark mode"
        );
    }

    if (themeLabel) {
        themeLabel.textContent =
            isDark ? "Light mode" : "Dark mode";
    }

    const themeMeta = document.querySelector(
        'meta[name="theme-color"]'
    );

    if (themeMeta) {
        themeMeta.setAttribute(
            "content",
            isDark ? "#080c14" : "#f8fafc"
        );
    }
}

function toggleTheme() {
    const current =
        document.documentElement.dataset.theme;

    const next =
        current === "dark" ? "light" : "dark";

    applyTheme(next);

    try {
        localStorage.setItem("aes-studio-theme", next);
    } catch {
        // Local storage may be disabled.
    }
}

function initTheme() {
    let savedTheme = "light";

    try {
        savedTheme =
            localStorage.getItem("aes-studio-theme") || "light";
    } catch {
        // Use light theme as fallback.
    }

    applyTheme(savedTheme);
}

// ==========================================================
// DRAG AND DROP
// ==========================================================

function initDragAndDrop() {
    if (!dropZone) return;

    ["dragenter", "dragover"].forEach(eventName => {
        dropZone.addEventListener(eventName, event => {
            event.preventDefault();
            dropZone.classList.add("drag-active");
        });
    });

    ["dragleave", "drop"].forEach(eventName => {
        dropZone.addEventListener(eventName, event => {
            event.preventDefault();
            dropZone.classList.remove("drag-active");
        });
    });

    dropZone.addEventListener("drop", event => {
        const files =
            event.dataTransfer && event.dataTransfer.files;

        if (!files || !files.length) return;

        const file = files[0];
        const reader = new FileReader();

        reader.onload = loadEvent => {
            payloadInput.value =
                String(loadEvent.target.result || "");

            updateInputStats();

            showToast(`Loaded ${file.name}`, "success");
        };

        reader.onerror = () => {
            showToast("Unable to read the selected file.", "error");
        };

        reader.readAsText(file);
    });
}

// ==========================================================
// EVENT LISTENERS
// ==========================================================

if (decryptBtn) {
    decryptBtn.addEventListener("click", processPayload);
}

if (clearBtn) {
    clearBtn.addEventListener("click", clearWorkspace);
}

if (pasteBtn) {
    pasteBtn.addEventListener("click", pasteFromClipboard);
}

if (copyBtn) {
    copyBtn.addEventListener("click", copyOutput);
}

if (downloadBtn) {
    downloadBtn.addEventListener("click", downloadOutput);
}

if (formatBtn) {
    formatBtn.addEventListener("click", togglePrettify);
}

if (themeToggle) {
    themeToggle.addEventListener("click", toggleTheme);
}

if (payloadInput) {
    payloadInput.addEventListener("input", updateInputStats);

    payloadInput.addEventListener("keydown", event => {
        if (
            (event.ctrlKey || event.metaKey) &&
            event.key === "Enter"
        ) {
            event.preventDefault();
            processPayload();
        }
    });
}

// Modal controls
if (closePasteModalBtn) {
    closePasteModalBtn.addEventListener(
        "click",
        closePasteModal
    );
}

if (cancelPasteModalBtn) {
    cancelPasteModalBtn.addEventListener(
        "click",
        closePasteModal
    );
}

if (applyPasteModalBtn) {
    applyPasteModalBtn.addEventListener(
        "click",
        () => applyModalPaste(false)
    );
}

if (applyAndDecryptBtn) {
    applyAndDecryptBtn.addEventListener(
        "click",
        () => applyModalPaste(true)
    );
}

if (modalPasteInput) {
    modalPasteInput.addEventListener(
        "input",
        updateModalStats
    );

    modalPasteInput.addEventListener(
        "paste",
        () => setTimeout(updateModalStats, 50)
    );

    modalPasteInput.addEventListener("keydown", event => {
        if (
            (event.ctrlKey || event.metaKey) &&
            event.key === "Enter"
        ) {
            event.preventDefault();
            applyModalPaste(true);
        }
    });
}

if (pasteModal) {
    pasteModal.addEventListener("click", event => {
        if (event.target === pasteModal) {
            closePasteModal();
        }
    });
}

document.addEventListener("keydown", event => {
    if (
        event.key === "Escape" &&
        pasteModal &&
        pasteModal.classList.contains("active")
    ) {
        closePasteModal();
    }
});

// Synchronize output gutter scrolling.
if (outputPre && lineGutter) {
    outputPre.addEventListener("scroll", () => {
        scheduleWindow();
    });
}

// ==========================================================
// INITIALIZATION
// ==========================================================

initTheme();
initDragAndDrop();
updateInputStats();
resetOutput();