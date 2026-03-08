const { createApp, ref, computed, onMounted } = Vue;

createApp({
  setup() {
    const loading = ref(false);
    const scanners = ref([]);
    const scanResult = ref(null);
    const error = ref("");
    const uploadedFiles = ref([]);
    const selectedFolderName = ref("");
    const selectedReportFormat = ref("");

    const form = ref({
      target_url: "",
      allow_network: false,
      allow_external_url: false,
      out_dir: "",
      extra_cli_args: "",
      formats: {
        json: true,
        sarif: false,
        html: true,
      },
      enabled: [],
      project_name: "target",
      max_files: 5000,
      max_file_bytes: 1048576,
      timeout_seconds: 7,
      max_bytes: 200000,
    });

    const findingCount = computed(() => scanResult.value?.report?.findings?.length || 0);
    const availableReportFormats = computed(() => Object.keys(scanResult.value?.files_written || {}));

    const bytesToBase64 = (bytes) => {
      let binary = "";
      const chunkSize = 0x8000;
      for (let i = 0; i < bytes.length; i += chunkSize) {
        const chunk = bytes.subarray(i, i + chunkSize);
        binary += String.fromCharCode(...chunk);
      }
      return btoa(binary);
    };

    const onFolderSelected = async (event) => {
      error.value = "";
      const files = Array.from(event.target.files || []);
      if (!files.length) {
        uploadedFiles.value = [];
        selectedFolderName.value = "";
        return;
      }

      const firstRel = files[0].webkitRelativePath || files[0].name;
      selectedFolderName.value = firstRel.split("/")[0] || "selected-folder";

      const encoded = [];
      for (const file of files) {
        const relPath = file.webkitRelativePath || file.name;
        const buf = await file.arrayBuffer();
        encoded.push({
          path: relPath,
          content_base64: bytesToBase64(new Uint8Array(buf)),
        });
      }
      uploadedFiles.value = encoded;
    };

    const selectedFormats = () => {
      const picks = [];
      if (form.value.formats.json) picks.push("json");
      if (form.value.formats.sarif) picks.push("sarif");
      if (form.value.formats.html) picks.push("html");
      return picks;
    };

    const loadScanners = async () => {
      const response = await fetch("/api/scanners");
      const data = await response.json();
      scanners.value = data.scanners || [];
      form.value.enabled = scanners.value.map((s) => s.scanner_id);
    };

    const loadLatestScan = async () => {
      try {
        const response = await fetch("/api/scan", { method: "GET" });
        if (!response.ok) {
          return;
        }
        scanResult.value = await response.json();
      } catch (_) {
        // Keep UI interactive even if no latest result exists yet.
      }
    };

    const toggleScanner = (scannerId) => {
      const has = form.value.enabled.includes(scannerId);
      form.value.enabled = has
        ? form.value.enabled.filter((s) => s !== scannerId)
        : [...form.value.enabled, scannerId];
    };

    const openReportFile = (format) => {
      window.open(`/api/report-file?format=${encodeURIComponent(format)}`, "_blank");
    };

    const runScan = async () => {
      loading.value = true;
      error.value = "";
      scanResult.value = null;
      try {
        if (!uploadedFiles.value.length) {
          throw new Error("Select a folder first.");
        }

        const payload = {
          target_url: form.value.target_url,
          allow_network: form.value.allow_network,
          allow_external_url: form.value.allow_external_url,
          out_dir: form.value.out_dir,
          scanner_ids: form.value.enabled,
          extra_cli_args: form.value.extra_cli_args,
          formats: selectedFormats(),
          uploaded_files: uploadedFiles.value,
          config: {
            project_name: form.value.project_name,
            max_files: Number(form.value.max_files),
            max_file_bytes: Number(form.value.max_file_bytes),
            web: {
              timeout_seconds: Number(form.value.timeout_seconds),
              max_bytes: Number(form.value.max_bytes),
            },
          },
        };

        const response = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });

        const data = await response.json();
        if (!response.ok) {
          throw new Error(data.error || "Scan failed");
        }
        scanResult.value = data;
        selectedReportFormat.value = Object.keys(data.files_written || {})[0] || "";
      } catch (err) {
        error.value = err?.message || String(err);
      } finally {
        loading.value = false;
      }
    };

    onMounted(() => {
      loadScanners();
      loadLatestScan();
    });

    return {
      loading,
      scanners,
      form,
      scanResult,
      findingCount,
      availableReportFormats,
      error,
      selectedFolderName,
      selectedReportFormat,
      runScan,
      onFolderSelected,
      toggleScanner,
      openReportFile,
      allowExternalUrlHelp:
        "Allow fetching non-local URLs (by default only localhost/loopback is allowed)",
    };
  },
  template: `
    <main>
      <h1>OWASP Analyzer</h1>
      <p class="subtitle">Pick a local folder and scan it from the browser without CLI input.</p>

      <section class="card">
        <div class="grid">
          <div>
            <label>File / Folder</label>
            <input type="file" webkitdirectory directory multiple @change="onFolderSelected" />
            <p class="small" v-if="selectedFolderName">Selected: {{ selectedFolderName }}</p>
          </div>
          <div>
            <label>Target URL (optional)</label>
            <input type="text" v-model="form.target_url" placeholder="https://localhost:8443" />
          </div>
          <div>
            <label>Output Directory (optional)</label>
            <input type="text" v-model="form.out_dir" placeholder="/Users/you/project/out/web/custom" />
          </div>
        </div>

        <div class="row">
          <label class="pill"><input type="checkbox" v-model="form.allow_network" /> Allow network fetch</label>
          <label class="pill">
            <input type="checkbox" v-model="form.allow_external_url" /> Allow external URL
            <span class="info-icon" :title="allowExternalUrlHelp">i</span>
          </label>
        </div>

        <div class="row">
          <label class="pill"><input type="checkbox" v-model="form.formats.json" /> JSON</label>
          <label class="pill"><input type="checkbox" v-model="form.formats.sarif" /> SARIF</label>
          <label class="pill"><input type="checkbox" v-model="form.formats.html" /> HTML</label>
        </div>

        <h3>Scanners</h3>
        <div class="row">
          <label class="pill" v-for="scanner in scanners" :key="scanner.scanner_id">
            <input
              type="checkbox"
              :checked="form.enabled.includes(scanner.scanner_id)"
              @change="toggleScanner(scanner.scanner_id)"
            />
            {{ scanner.scanner_id }}
            <span class="info-icon" :title="scanner.description">i</span>
          </label>
        </div>
        <div>
          <label>Extra CLI Args (optional)</label>
          <input type="text" v-model="form.extra_cli_args" placeholder="--formats json html --disable-scanners web_passive" />
        </div>

        <h3>Config</h3>
        <div class="grid">
          <div>
            <label>Project Name</label>
            <input type="text" v-model="form.project_name" />
          </div>
          <div>
            <label>Max Files</label>
            <input type="number" v-model="form.max_files" />
          </div>
          <div>
            <label>Max File Bytes</label>
            <input type="number" v-model="form.max_file_bytes" />
          </div>
          <div>
            <label>Web Timeout Seconds</label>
            <input type="number" v-model="form.timeout_seconds" />
          </div>
          <div>
            <label>Web Max Bytes</label>
            <input type="number" v-model="form.max_bytes" />
          </div>
        </div>

        <button @click="runScan" :disabled="loading">
          {{ loading ? 'Scanning...' : 'Run Scan' }}
        </button>
      </section>

      <section class="card" v-if="error">
        <h2>Error</h2>
        <pre class="error">{{ error }}</pre>
      </section>

      <section class="card" v-if="scanResult">
        <h2>Results</h2>
        <p class="small">Findings: {{ findingCount }}</p>
        <p class="small" v-if="scanResult.report?.meta">Scanners: {{ scanResult.report.meta.enabled_scanners.join(', ') }}</p>
        <p class="small" v-if="scanResult.cli_args_used?.length">CLI args: {{ scanResult.cli_args_used.join(' ') }}</p>
        <div v-if="availableReportFormats.length">
          <label>Report File</label>
          <select v-model="selectedReportFormat">
            <option disabled value="">Choose report format</option>
            <option v-for="fmt in availableReportFormats" :key="fmt" :value="fmt">{{ fmt.toUpperCase() }}</option>
          </select>
          <div class="row" v-if="selectedReportFormat">
            <button
              v-if="selectedReportFormat === 'json'"
              type="button"
              @click="openReportFile('json')"
            >
              Open JSON Filepath
            </button>
            <button
              v-if="selectedReportFormat === 'sarif'"
              type="button"
              @click="openReportFile('sarif')"
            >
              Open SARIF Filepath
            </button>
            <button
              v-if="selectedReportFormat === 'html'"
              type="button"
              @click="openReportFile('html')"
            >
              Open HTML Filepath
            </button>
          </div>
        </div>

        <div class="findings">
          <article class="finding" v-for="finding in scanResult.report.findings" :key="finding.finding_id">
            <h3>
              <span class="sev" :class="'sev-' + finding.severity">{{ finding.severity }}</span>
              {{ finding.title }}
            </h3>
            <p class="meta">{{ finding.owasp_id }} - {{ finding.owasp_name }} | {{ finding.scanner_id }}</p>
            <p>{{ finding.description }}</p>
            <p class="small"><strong>Location:</strong> {{ finding.location.path || finding.location.url || 'n/a' }}<span v-if="finding.location.line">:{{ finding.location.line }}</span></p>
            <p class="small"><strong>Evidence:</strong> {{ finding.evidence.message }}</p>
            <p class="small"><strong>Remediation:</strong> {{ finding.remediation }}</p>
          </article>
        </div>
      </section>
    </main>
  `,
}).mount("#app");
