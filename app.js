// PhishGuard // Core Application Controller
document.addEventListener("DOMContentLoaded", () => {
    
    // ----------------------------------------------------
    // 1. STATE MANAGEMENT
    // ----------------------------------------------------
    const state = {
        vtKey: localStorage.getItem("phishguard_vt_key") || "",
        history: JSON.parse(localStorage.getItem("phishguard_scan_history")) || [],
        vulnerabilities: JSON.parse(localStorage.getItem("phishguard_vulns")) || [],
        map: null,
        mapMarker: null,
        currentScoreInterval: null
    };

    // DOM Caches
    const el = {
        scanUrlInput: document.getElementById("scan-url-input"),
        btnStartScan: document.getElementById("btn-start-scan"),
        scanSpinner: document.getElementById("scan-spinner"),
        
        // Gauge
        riskScoreLbl: document.getElementById("risk-score-lbl"),
        gaugeFillRing: document.getElementById("gauge-fill-ring"),
        riskLevelBadge: document.getElementById("risk-level-badge"),
        lblDomainIp: document.getElementById("lbl-domain-ip"),
        lblDomainCountry: document.getElementById("lbl-domain-country"),
        
        // History
        historyContainer: document.getElementById("history-container"),
        btnClearHistory: document.getElementById("btn-clear-history"),
        
        // Console Log
        consoleLogs: document.getElementById("console-logs"),
        consoleStatusText: document.getElementById("console-status-text"),
        
        // Verdict
        panelVerdict: document.getElementById("panel-verdict"),
        verdictTitle: document.getElementById("verdict-title"),
        verdictExplanation: document.getElementById("verdict-explanation"),
        verdictIconSymbol: document.getElementById("verdict-icon-symbol"),
        
        // Accordions Section
        analysisResultsSection: document.getElementById("analysis-results-section"),
        accordionCards: document.querySelectorAll(".accordion-card"),
        
        // Heuristics Details
        aiFlagsList: document.getElementById("ai-flags-list"),
        
        // WHOIS Details
        lblWhoisRegistrar: document.getElementById("lbl-whois-registrar"),
        lblWhoisCreated: document.getElementById("lbl-whois-created"),
        lblWhoisAge: document.getElementById("lbl-whois-age"),
        lblWhoisExpiry: document.getElementById("lbl-whois-expiry"),
        btnToggleRawWhois: document.getElementById("btn-toggle-raw-whois"),
        rawWhoisText: document.getElementById("raw-whois-text"),
        
        // SSL Details
        sslStatusIndicator: document.getElementById("ssl-status-indicator"),
        lblSslIssuer: document.getElementById("lbl-ssl-issuer"),
        lblSslSubject: document.getElementById("lbl-ssl-subject"),
        lblSslExpiry: document.getElementById("lbl-ssl-expiry"),
        lblSslRemaining: document.getElementById("lbl-ssl-remaining"),
        
        // VT Details
        vtMaliciousCount: document.getElementById("vt-malicious-count"),
        vtSuspiciousCount: document.getElementById("vt-suspicious-count"),
        vtHarmlessCount: document.getElementById("vt-harmless-count"),
        vtUndetectedCount: document.getElementById("vt-undetected-count"),
        vtSimulatedWarning: document.getElementById("vt-simulated-warning"),
        
        // Geolocation Map Panel
        lowerPanelsSection: document.getElementById("lower-panels-section"),
        
        // Settings Modal
        btnToggleSettings: document.getElementById("btn-toggle-settings"),
        settingsModal: document.getElementById("settings-modal"),
        btnCloseSettings: document.getElementById("btn-close-settings"),
        btnCancelSettings: document.getElementById("btn-cancel-settings"),
        btnSaveSettings: document.getElementById("btn-save-settings"),
        settingsVtKey: document.getElementById("settings-vt-key"),
        
        // Vulnerabilities Registry
        vulnHistoryRows: document.getElementById("vuln-history-rows"),
        btnClearVulns: document.getElementById("btn-clear-vulns")
    };

    // Initialize Settings input values
    el.settingsVtKey.value = state.vtKey;

    // ----------------------------------------------------
    // 2. CONSOLE TERMINAL UTILITIES
    // ----------------------------------------------------
    function clearConsole() {
        el.consoleLogs.innerHTML = "";
    }

    function writeLog(text, type = "muted") {
        const line = document.createElement("div");
        line.className = `log-line text-${type}`;
        line.textContent = `> ${text}`;
        el.consoleLogs.appendChild(line);
        el.consoleLogs.scrollTop = el.consoleLogs.scrollHeight;
    }

    // ----------------------------------------------------
    // 3. UI ACCORDION HANDLERS
    // ----------------------------------------------------
    el.accordionCards.forEach(card => {
        const trigger = card.querySelector(".accordion-trigger");
        trigger.addEventListener("click", () => {
            const isActive = card.classList.contains("active");
            
            // Close all
            el.accordionCards.forEach(c => c.classList.remove("active"));
            
            // Open clicked
            if (!isActive) {
                card.classList.add("active");
            }
        });
    });

    // Toggle raw WHOIS view
    el.btnToggleRawWhois.addEventListener("click", () => {
        const isHidden = el.rawWhoisText.style.display === "none";
        if (isHidden) {
            el.rawWhoisText.style.display = "block";
            el.btnToggleRawWhois.textContent = "Hide Raw Output";
        } else {
            el.rawWhoisText.style.display = "none";
            el.btnToggleRawWhois.textContent = "View Raw Output";
        }
    });

    // ----------------------------------------------------
    // 4. SETTINGS MODAL MANAGERS
    // ----------------------------------------------------
    el.btnToggleSettings.addEventListener("click", () => {
        el.settingsModal.style.display = "flex";
    });

    const closeModal = () => {
        el.settingsModal.style.display = "none";
        el.settingsVtKey.value = state.vtKey; // Reset to saved value
    };

    el.btnCloseSettings.addEventListener("click", closeModal);
    el.btnCancelSettings.addEventListener("click", closeModal);

    el.btnSaveSettings.addEventListener("click", () => {
        const val = el.settingsVtKey.value.trim();
        state.vtKey = val;
        localStorage.setItem("phishguard_vt_key", val);
        el.settingsModal.style.display = "none";
        writeLog("VirusTotal API Key configurations updated and stored locally.", "info");
    });

    // ----------------------------------------------------
    // 5. SCAN HISTORY ENGINE
    // ----------------------------------------------------
    function renderHistory() {
        el.historyContainer.innerHTML = "";
        if (state.history.length === 0) {
            el.historyContainer.innerHTML = `<div class="history-empty">No scan records.</div>`;
            return;
        }

        // Loop reverse order (newest first)
        state.history.slice(-8).reverse().forEach(item => {
            const div = document.createElement("div");
            div.className = "history-item";
            div.title = item.url;
            
            let badgeClass = "safe";
            if (item.score > 70) badgeClass = "malicious";
            else if (item.score > 35) badgeClass = "suspicious";

            div.innerHTML = `
                <span class="history-url">${item.domain}</span>
                <span class="history-score ${badgeClass}">${item.score}</span>
            `;
            
            div.addEventListener("click", () => {
                el.scanUrlInput.value = item.url;
                executeScanSequence(item.url);
            });

            el.historyContainer.appendChild(div);
        });
    }

    el.btnClearHistory.addEventListener("click", () => {
        state.history = [];
        localStorage.removeItem("phishguard_scan_history");
        renderHistory();
        writeLog("Cleared scan history.", "muted");
    });

    renderHistory();

    // ----------------------------------------------------
    // 5.5 VULNERABILITY REGISTRY ENGINE
    // ----------------------------------------------------
    function renderVulnerabilities() {
        el.vulnHistoryRows.innerHTML = "";
        
        if (state.vulnerabilities.length === 0) {
            el.vulnHistoryRows.innerHTML = `<tr id="vuln-empty-row"><td colspan="3" style="text-align: center; color: var(--text-muted); padding: 12px 0;">No vulnerabilities recorded.</td></tr>`;
            return;
        }

        // Render in reverse order (newest first)
        state.vulnerabilities.slice().reverse().forEach(item => {
            const tr = document.createElement("tr");
            
            let badgeClass = "safe";
            if (item.score > 70) badgeClass = "malicious";
            else if (item.score > 35) badgeClass = "suspicious";

            // Format vulnerability tags
            let vulnsHtml = "";
            if (item.vulns && item.vulns.length > 0) {
                item.vulns.forEach(v => {
                    const isHigh = v.includes("SSL") || v.includes("Typosquatting") || v.includes("VT Malicious");
                    const klass = isHigh ? "vuln-list-item danger" : "vuln-list-item";
                    vulnsHtml += `<span class="${klass}">${v}</span>`;
                });
            } else {
                vulnsHtml = `<span style="color: var(--text-muted);">None</span>`;
            }

            tr.innerHTML = `
                <td style="padding: 8px 4px; font-weight: 600; cursor: pointer; color: var(--accent-main);">${item.domain}</td>
                <td style="padding: 8px 4px; text-align: center;"><span class="vuln-risk-badge ${badgeClass}">${item.score}</span></td>
                <td style="padding: 8px 4px; line-height: 1.4;">${vulnsHtml}</td>
            `;
            
            // Domain cell click scans the domain again
            tr.querySelector("td").addEventListener("click", () => {
                el.scanUrlInput.value = item.url;
                executeScanSequence(item.url);
            });

            el.vulnHistoryRows.appendChild(tr);
        });
    }

    el.btnClearVulns.addEventListener("click", () => {
        state.vulnerabilities = [];
        localStorage.removeItem("phishguard_vulns");
        renderVulnerabilities();
        writeLog("Cleared vulnerability history registry.", "muted");
    });

    renderVulnerabilities();

    // ----------------------------------------------------
    // 6. MAP ENGINE (LEAFLET IP GEOLOCATION)
    // ----------------------------------------------------
    function updateThreatMap(lat, lon, ip, city, country) {
        if (!lat || !lon) {
            return;
        }

        // Re-reveal maps section
        el.lowerPanelsSection.style.display = "block";

        // Leaflet setup
        if (!state.map) {
            state.map = L.map('threat-map').setView([lat, lon], 3);
            
            // Sleek CartoDB Dark Matter map tile layers
            L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
                attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors &copy; <a href="https://carto.com/attributions">CARTO</a>',
                subdomains: 'abcd',
                maxZoom: 20
            }).addTo(state.map);
        } else {
            state.map.setView([lat, lon], 3);
        }

        // Add Marker
        if (state.mapMarker) {
            state.mapMarker.setLatLng([lat, lon]);
        } else {
            state.mapMarker = L.marker([lat, lon]).addTo(state.map);
        }
        
        state.mapMarker.bindPopup(`
            <div style="font-size: 0.8rem; line-height: 1.4;">
                <strong style="color: var(--accent-main);">Server Geolocation</strong><br>
                <b>IP:</b> ${ip}<br>
                <b>Location:</b> ${city}, ${country}
            </div>
        `).openPopup();
        
        // Invalidate map size so it fits container after dynamic rendering
        setTimeout(() => {
            state.map.invalidateSize();
        }, 100);
    }

    // ----------------------------------------------------
    // 7. THREAT GAUGE ANIMATOR
    // ----------------------------------------------------
    function animateRiskGauge(targetScore) {
        // Clear old intervals
        if (state.currentScoreInterval) {
            clearInterval(state.currentScoreInterval);
        }

        let currentVal = 0;
        
        // Circumference of R=50 is 314.16
        const maxOffset = 314.16;

        // Reset ring
        el.gaugeFillRing.style.strokeDashoffset = maxOffset;

        if (targetScore === 0) {
            el.riskScoreLbl.textContent = "0";
            el.gaugeFillRing.style.stroke = "var(--accent-safe)";
            return;
        }

        state.currentScoreInterval = setInterval(() => {
            currentVal += 1;
            if (currentVal > targetScore) {
                clearInterval(state.currentScoreInterval);
                return;
            }

            // Draw Score Value
            el.riskScoreLbl.textContent = currentVal;

            // Compute Ring Offset
            const percent = currentVal / 100;
            el.gaugeFillRing.style.strokeDashoffset = maxOffset - (percent * maxOffset);

            // Change Stroke color dynamically based on rating levels
            if (currentVal > 70) {
                el.gaugeFillRing.style.stroke = "var(--accent-danger)";
            } else if (currentVal > 35) {
                el.gaugeFillRing.style.stroke = "var(--accent-suspicious)";
            } else {
                el.gaugeFillRing.style.stroke = "var(--accent-safe)";
            }
        }, 12);
    }

    // ----------------------------------------------------
    // 8. SCAN ORCHESTRATOR
    // ----------------------------------------------------
    function executeScanSequence(url) {
        // UI Clean slate
        el.btnStartScan.disabled = true;
        el.scanSpinner.style.display = "inline-block";
        el.consoleStatusText.textContent = "SCANNING";
        el.consoleStatusText.style.background = "rgba(0, 229, 255, 0.1)";
        el.consoleStatusText.style.color = "var(--accent-main)";
        clearConsole();
        
        // Hide panel sections
        el.panelVerdict.style.display = "none";
        el.analysisResultsSection.style.display = "none";
        el.lowerPanelsSection.style.display = "none";
        
        // Log timelines simulated triggers
        writeLog(`Initializing PhishGuard threat audit for: ${url}`, "info");
        
        setTimeout(() => {
            writeLog("1. Resolving hostname domain IP mapping records...", "muted");
        }, 300);

        setTimeout(() => {
            writeLog("2. Opening TCP connection check for WHOIS lookup (Port 43)...", "muted");
        }, 650);

        setTimeout(() => {
            writeLog("3. Starting secure SSL handshakes audit (Port 443)...", "muted");
        }, 1000);

        setTimeout(() => {
            writeLog("4. Running local AI phishing heuristic rules engine...", "muted");
        }, 1300);

        setTimeout(() => {
            writeLog("5. Routing security reports from threat feeds...", "muted");
            
            // Initiate HTTP backend API call
            const encodedUrl = encodeURIComponent(url);
            const apiEndpoint = `/api/scan?url=${encodedUrl}&vt_key=${state.vtKey}`;
            
            fetch(apiEndpoint)
                .then(response => {
                    if (!response.ok) {
                        throw new Error(`HTTP network error: status code ${response.status}`);
                    }
                    return response.json();
                })
                .then(data => {
                    if (!data.success) {
                        writeLog(`Scanner Error: ${data.error || "Unknown error occurred"}`, "danger");
                        el.consoleStatusText.textContent = "ERROR";
                        el.consoleStatusText.style.background = "rgba(255, 23, 68, 0.1)";
                        el.consoleStatusText.style.color = "var(--accent-danger)";
                        stopLoading();
                        return;
                    }

                    // Success! Display results
                    writeLog("Audit sequence complete. Ingesting threat profile to dashboard.", "success");
                    el.consoleStatusText.textContent = "COMPLETE";
                    el.consoleStatusText.style.background = "rgba(0, 230, 118, 0.1)";
                    el.consoleStatusText.style.color = "var(--accent-safe)";
                    
                    renderScanResults(url, data);
                })
                .catch(err => {
                    writeLog(`Fatal Scanner Failure: ${err.message}`, "danger");
                    el.consoleStatusText.textContent = "CRASHED";
                    el.consoleStatusText.style.background = "rgba(255, 23, 68, 0.1)";
                    el.consoleStatusText.style.color = "var(--accent-danger)";
                    stopLoading();
                });

        }, 1700);
    }

    function renderScanResults(url, data) {
        stopLoading();
        
        // 1. IP and basic details
        el.lblDomainIp.textContent = data.ip;
        el.lblDomainCountry.textContent = data.geo.country || "Unknown / Local";
        
        // 2. Combined Risk score
        const score = data.risk_score;
        animateRiskGauge(score);
        
        // Risk Badge Level
        el.riskLevelBadge.textContent = data.risk_level;
        if (score > 70) {
            el.riskLevelBadge.className = "risk-badge badge-malicious";
            el.panelVerdict.className = "card panel-summary-verdict malicious";
            el.verdictTitle.textContent = "Site Flagged Malicious";
            el.verdictTitle.style.color = "var(--accent-danger)";
            el.verdictIconSymbol.textContent = "⚠️";
        } else if (score > 35) {
            el.riskLevelBadge.className = "risk-badge badge-suspicious";
            el.panelVerdict.className = "card panel-summary-verdict suspicious";
            el.verdictTitle.textContent = "Site Flagged Suspicious";
            el.verdictTitle.style.color = "var(--accent-suspicious)";
            el.verdictIconSymbol.textContent = "⚡";
        } else {
            el.riskLevelBadge.className = "risk-badge badge-safe";
            el.panelVerdict.className = "card panel-summary-verdict safe";
            el.verdictTitle.textContent = "Domain Secure";
            el.verdictTitle.style.color = "var(--accent-safe)";
            el.verdictIconSymbol.textContent = "🛡️";
        }
        
        // Explanation Verdict
        el.verdictExplanation.textContent = data.ai_phishing.explanation;
        el.panelVerdict.style.display = "block";

        // 3. AI Heuristics List
        el.aiFlagsList.innerHTML = "";
        const reasons = data.ai_phishing.reasons;
        if (!reasons || reasons.length === 0) {
            el.aiFlagsList.innerHTML = `<li class="flag-safe">🛡️ Clean domain lexical footprint. No indicators triggered.</li>`;
        } else {
            reasons.forEach(reason => {
                const li = document.createElement("li");
                // Class determines weight of the warning
                if (reason.includes("extremely new") || reason.includes("raw IP") || reason.includes("Typosquatting")) {
                    li.className = "flag-danger";
                    li.innerHTML = `🚨 <strong>High:</strong> ${reason}`;
                } else {
                    li.className = "flag-warning";
                    li.innerHTML = `⚠️ <strong>Medium:</strong> ${reason}`;
                }
                el.aiFlagsList.appendChild(li);
            });
        }

        // 4. WHOIS info card
        el.lblWhoisRegistrar.textContent = data.whois.registrar || "Unknown";
        el.lblWhoisCreated.textContent = data.whois.created_date || "Unknown";
        el.lblWhoisExpiry.textContent = data.whois.expiry_date || "Unknown";
        
        const age = data.whois.domain_age_days;
        el.lblWhoisAge.textContent = age !== -1 ? `${age} Days` : "Unknown Age";
        
        el.rawWhoisText.textContent = data.whois.raw || "No WHOIS registry details returned.";
        el.rawWhoisText.style.display = "none";
        el.btnToggleRawWhois.textContent = "View Raw Output";

        // 5. SSL info card
        if (data.ssl.valid) {
            el.sslStatusIndicator.innerHTML = `<span class="status-marker success"></span><span class="status-lbl">Valid SSL Certificate</span>`;
            el.lblSslIssuer.textContent = data.ssl.issuer;
            el.lblSslSubject.textContent = data.ssl.subject;
            el.lblSslExpiry.textContent = data.ssl.valid_to;
            el.lblSslRemaining.textContent = `${data.ssl.days_remaining} Days`;
        } else {
            const errStr = data.ssl.error || "No active SSL certificate handshake configured.";
            el.sslStatusIndicator.innerHTML = `<span class="status-marker danger"></span><span class="status-lbl text-danger">Unsecured SSL Connection</span>`;
            el.lblSslIssuer.textContent = "N/A";
            el.lblSslSubject.textContent = "N/A";
            el.lblSslExpiry.textContent = "N/A";
            el.lblSslRemaining.textContent = errStr;
        }

        // 6. VirusTotal info card
        el.vtMaliciousCount.textContent = data.virustotal.engines_malicious || 0;
        el.vtSuspiciousCount.textContent = data.virustotal.engines_suspicious || 0;
        el.vtHarmlessCount.textContent = data.virustotal.engines_harmless || 0;
        el.vtUndetectedCount.textContent = data.virustotal.engines_undetected || 0;
        
        if (data.virustotal.simulated) {
            el.vtSimulatedWarning.style.display = "block";
            el.vtSimulatedWarning.innerHTML = `<span>⚠️ Querying simulated threat profile (no VirusTotal API key entered).</span>`;
        } else {
            el.vtSimulatedWarning.style.display = "block";
            el.vtSimulatedWarning.innerHTML = `<span style="color: var(--accent-safe);">✔ Live Connection: ${data.virustotal.reputation_message}</span>`;
        }

        // Show accordions container
        el.analysisResultsSection.style.display = "flex";

        // 7. Update Map
        if (data.geo && data.geo.lat) {
            updateThreatMap(data.geo.lat, data.geo.lon, data.ip, data.geo.city, data.geo.country);
        } else {
            el.lowerPanelsSection.style.display = "none";
        }

        // 8. Add to history & vulnerability registry
        addScanToHistory(url, data.domain, score);
        logVulnerabilitiesIfDetected(url, data);
    }

    function addScanToHistory(url, domain, score) {
        // Avoid duplicates in history list
        state.history = state.history.filter(item => item.url.toLowerCase() !== url.toLowerCase());
        
        state.history.push({
            url: url,
            domain: domain,
            score: score
        });
        
        // Keep max 15 items
        if (state.history.length > 15) {
            state.history.shift();
        }
        
        localStorage.setItem("phishguard_scan_history", JSON.stringify(state.history));
        renderHistory();
    }

    function logVulnerabilitiesIfDetected(url, data) {
        const threatTerms = [];
        
        // 1. SSL checks
        if (!data.ssl.valid) {
            threatTerms.push("Unsecured SSL");
        }
        
        // 2. AI heuristics check
        const reasons = data.ai_phishing.reasons || [];
        reasons.forEach(r => {
            const rl = r.toLowerCase();
            if (rl.includes("typosquatting") && !threatTerms.includes("Typosquatting")) {
                threatTerms.push("Typosquatting");
            }
            if (rl.includes("extremely new") && !threatTerms.includes("Recent Domain")) {
                threatTerms.push("Recent Domain");
            }
            if (rl.includes("sensitive keyword") && !threatTerms.includes("Keywords")) {
                threatTerms.push("Sensitive Keywords");
            }
            if (rl.includes("raw ip") && !threatTerms.includes("Raw IP Host")) {
                threatTerms.push("Raw IP Host");
            }
            if (rl.includes("suspicious top-level domain") && !threatTerms.includes("Suspicious TLD")) {
                threatTerms.push("Suspicious TLD");
            }
            if (rl.includes("high subdomains density") && !threatTerms.includes("Subdomain Abuse")) {
                threatTerms.push("Subdomain Abuse");
            }
        });
        
        // 3. VirusTotal checks
        if (data.virustotal && data.virustotal.engines_malicious > 0) {
            threatTerms.push(`VT Malicious (${data.virustotal.engines_malicious})`);
        }
        
        // If threat terms exist or risk score is high, log the vulnerability
        if (threatTerms.length > 0 || data.risk_score > 35) {
            // Avoid duplicates of same domain
            state.vulnerabilities = state.vulnerabilities.filter(item => item.domain.toLowerCase() !== data.domain.toLowerCase());
            
            state.vulnerabilities.push({
                domain: data.domain,
                url: url,
                score: data.risk_score,
                vulns: threatTerms,
                timestamp: Date.now()
            });
            
            // Keep max 20 items
            if (state.vulnerabilities.length > 20) {
                state.vulnerabilities.shift();
            }
            
            localStorage.setItem("phishguard_vulns", JSON.stringify(state.vulnerabilities));
            renderVulnerabilities();
        }
    }

    function stopLoading() {
        el.btnStartScan.disabled = false;
        el.scanSpinner.style.display = "none";
    }

    // ----------------------------------------------------
    // 9. EVENT BINDINGS
    // ----------------------------------------------------
    el.btnStartScan.addEventListener("click", () => {
        const urlVal = el.scanUrlInput.value.trim();
        if (urlVal) {
            executeScanSequence(urlVal);
        } else {
            writeLog("Scan cancelled: Please enter a target URL in the input field.", "danger");
        }
    });

    el.scanUrlInput.addEventListener("keypress", (e) => {
        if (e.key === "Enter") {
            const urlVal = el.scanUrlInput.value.trim();
            if (urlVal) {
                executeScanSequence(urlVal);
            }
        }
    });
});
