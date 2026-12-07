const API_BASE = "/api";
const REFRESH_INTERVAL = 30000;

let currentPage = 1;
let currentFilter = "";
let searchQuery = "";
let lastAnalyzedEmail = null;

let charts = {
    timeline: null,
    attackTypes: null,
    classification: null,
    threatDistribution: null,
    trend: null,
    attackDistribution: null,
    severity: null,
};

const esc = (value) =>
    String(value ?? "").replace(
        /[&<>"']/g,
        (character) =>
            ({
                "&": "&amp;",
                "<": "&lt;",
                ">": "&gt;",
                '"': "&quot;",
                "'": "&#39;",
            })[character],
    );

const SAMPLES = {
    phish: {
        from: "security-alert@paypa1-support.com",
        to: "you@example.com",
        subject: "URGENT: Verify your account within 24 hours",
        content:
            "Dear customer, we detected suspicious activity. " +
            "Click http://paypa1-verify.example/login now " +
            "and confirm your password to avoid suspension.",
    },
    safe: {
        from: "team@university.edu",
        to: "you@example.com",
        subject: "Project meeting notes",
        content:
            "Hi, attached are the notes from Tuesday. " +
            "Let me know if I missed anything before Friday.",
    },
};

document.addEventListener("DOMContentLoaded", async () => {
    setTheme(
        document.documentElement.dataset.theme || "light",
    );

    setupEventListeners();
    setupNavigation();

    const startPage = location.hash.slice(1);

    if (
        startPage
        && document.getElementById(`page-${startPage}`)
    ) {
        navigateTo(startPage);
    }

    await refreshDashboard();
    await checkMLStatus();

    setInterval(
        refreshDashboard,
        REFRESH_INTERVAL,
    );
});

function applyChartTheme() {
    const dark =
        document.documentElement.dataset.theme === "dark";

    Chart.defaults.color = dark ? "#8fa2b8" : "#5b6b7f";
    Chart.defaults.borderColor =
        dark ? "#1e2e45" : "#e6ebf0";
    Chart.defaults.font.family =
        "'IBM Plex Sans', sans-serif";
}

function setTheme(theme) {
    document.documentElement.dataset.theme = theme;

    try {
        localStorage.setItem(
            "ess-theme",
            theme,
        );
    } catch (error) {
        // Storage may be unavailable.
    }

    applyChartTheme();

    const icon =
        document.querySelector("#themeBtn i");

    if (icon) {
        icon.className =
            theme === "dark"
                ? "fas fa-sun"
                : "fas fa-moon";
    }

    if (charts.timeline) {
        refreshDashboard();
    }
}

function countUp(id, target, suffix = "") {
    const element = document.getElementById(id);

    if (!element) return;

    const start =
        parseFloat(element.dataset.value || 0);

    element.dataset.value = target;

    const decimals = suffix === "%" ? 1 : 0;

    const formatter = (number) =>
        number.toLocaleString(undefined, {
            minimumFractionDigits: decimals,
            maximumFractionDigits: decimals,
        }) + suffix;

    if (
        start === target
        || window.matchMedia(
            "(prefers-reduced-motion: reduce)",
        ).matches
    ) {
        element.textContent = formatter(target);
        return;
    }

    const startTime = performance.now();

    const step = (time) => {
        const progress = Math.min(
            (time - startTime) / 700,
            1,
        );

        const value =
            start
            + (target - start)
            * (1 - Math.pow(1 - progress, 3));

        element.textContent = formatter(value);

        if (progress < 1) {
            requestAnimationFrame(step);
        }
    };

    requestAnimationFrame(step);
}

function drawRadar(threats) {
    const box =
        document.getElementById("radarBlips");

    if (!box) return;

    box.innerHTML = threats
        .slice(0, 12)
        .map((threat) => {
            let hash = 0;

            for (
                const character
                of String(threat.email_from)
            ) {
                hash =
                    (hash * 31 + character.charCodeAt(0))
                    >>> 0;
            }

            const angle =
                (hash % 360) * Math.PI / 180;

            const radius =
                46
                - Math.min(
                    threat.confidence || 0,
                    1,
                ) * 30;

            const x =
                50 + radius * Math.cos(angle);

            const y =
                50 + radius * Math.sin(angle);

            const severityColor =
                threat.severity === "high"
                    ? "#ff6b72"
                    : "#f0b43a";

            const information =
                `${threat.threat_type} · `
                + `${threat.email_from} · `
                + `${((threat.confidence || 0) * 100).toFixed(0)}%`;

            return `
                <button
                    class="blip"
                    style="
                        left: ${x}%;
                        top: ${y}%;
                        --c: ${severityColor};
                    "
                    data-info="${esc(information)}"
                    aria-label="${esc(information)}"
                ></button>
            `;
        })
        .join("");

    const highCount = threats.filter(
        (threat) =>
            threat.severity === "high",
    ).length;

    if (threats.length) {
        document.getElementById("heroTitle").textContent =
            `${threats.length} threat`
            + `${threats.length > 1 ? "s" : ""}`
            + " on the radar";

        document.getElementById("heroText").textContent =
            `${highCount} high severity. `
            + "Closer to the centre means "
            + "higher confidence.";
    } else {
        document.getElementById("heroTitle").textContent =
            "All clear";

        document.getElementById("heroText").textContent =
            "No threats in the latest sweep.";
    }

    document.getElementById("heroSweep").textContent =
        new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
        });
}

function applySearch() {
    const rows =
        document.querySelectorAll(
            "#threatsTableBody "
            + "tr:not(.empty-row)",
        );

    rows.forEach((row) => {
        row.hidden =
            Boolean(searchQuery)
            && !row.textContent
                .toLowerCase()
                .includes(searchQuery);
    });
}

function setupEventListeners() {
    document
        .getElementById("refreshBtn")
        .addEventListener("click", () => {
            const button =
                document.getElementById("refreshBtn");

            button.classList.add("spin");

            setTimeout(() => {
                button.classList.remove("spin");
            }, 700);

            refreshDashboard();
            showToast(
                "Dashboard refreshed",
                "success",
            );
        });

    document
        .getElementById("searchInput")
        .addEventListener("input", (event) => {
            searchQuery =
                event.target.value
                    .trim()
                    .toLowerCase();

            if (
                searchQuery
                && !document
                    .getElementById("page-threats")
                    .classList.contains("active")
            ) {
                navigateTo("threats");
            }

            applySearch();
        });

    document
        .getElementById("themeBtn")
        .addEventListener("click", () => {
            setTheme(
                document.documentElement.dataset.theme === "dark"
                    ? "light"
                    : "dark",
            );

            refreshDashboard();

            if (
                document
                    .getElementById("page-analytics")
                    .classList.contains("active")
            ) {
                loadAnalytics();
            }
        });

    document
        .querySelector(".menu-toggle")
        .addEventListener("click", () => {
            document
                .querySelector(".sidebar")
                .classList.toggle("open");
        });

    const radar =
        document.getElementById("radar");

    const updateReadout = (text) => {
        document
            .getElementById("heroReadout")
            .textContent = text;
    };

    radar.addEventListener("mouseover", (event) => {
        const blip =
            event.target.closest(".blip");

        if (blip) {
            updateReadout(blip.dataset.info);
        }
    });

    radar.addEventListener("focusin", (event) => {
        const blip =
            event.target.closest(".blip");

        if (blip) {
            updateReadout(blip.dataset.info);
        }
    });

    radar.addEventListener("click", (event) => {
        const blip =
            event.target.closest(".blip");

        if (blip) {
            updateReadout(blip.dataset.info);
        }
    });

    document.addEventListener("click", (event) => {
        const sample =
            event.target.closest("[data-sample]");

        if (sample) {
            const selected =
                SAMPLES[sample.dataset.sample];

            document
                .getElementById("analyzeFrom")
                .value = selected.from;

            document
                .getElementById("analyzeTo")
                .value = selected.to;

            document
                .getElementById("analyzeSubject")
                .value = selected.subject;

            document
                .getElementById("analyzeContent")
                .value = selected.content;
        }

        const unblock =
            event.target.closest("[data-unblock]");

        if (unblock) {
            unblockSender(unblock.dataset.unblock);
        }

        const stop =
            event.target.closest("[data-stop]");

        if (stop) {
            stopImapMonitor(stop.dataset.stop);
        }
    });

    document
        .getElementById("trainModelBtn")
        .addEventListener("click", trainModel);

    document
        .getElementById("refreshThreatsBtn")
        .addEventListener("click", loadRecentThreats);

    document
        .getElementById("refreshThreatsListBtn")
        .addEventListener("click", loadThreats);

    document
        .getElementById("refreshBlockedBtn")
        .addEventListener("click", loadBlockedSenders);

    document
        .getElementById("analyzeForm")
        .addEventListener("submit", handleAnalyzeEmail);

    document
        .getElementById("blockEmailBtn")
        .addEventListener("click", handleBlockEmail);

    document
        .getElementById("generatePDFBtn")
        .addEventListener("click", generatePDFReport);

    document
        .getElementById("exportCSVBtn")
        .addEventListener("click", exportToCSV);

    document
        .getElementById("exportJSONBtn")
        .addEventListener("click", exportToJSON);

    document
        .getElementById("trainMLBtn")
        .addEventListener("click", trainModel);

    document
        .getElementById("resetSystemBtn")
        .addEventListener("click", handleSystemReset);

    document
        .getElementById("connectImapBtn")
        .addEventListener("click", connectImap);

    document
        .getElementById("toggleImapPassword")
        .addEventListener("click", () => {
            const input =
                document.getElementById("imapPassword");

            const icon =
                document.querySelector(
                    "#toggleImapPassword i",
                );

            if (input.type === "password") {
                input.type = "text";
                icon.className = "fas fa-eye-slash";
            } else {
                input.type = "password";
                icon.className = "fas fa-eye";
            }
        });

    setupModalListeners();
}

function setupModalListeners() {
    const modal =
        document.getElementById("confirmModal");

    const cancelButton =
        document.getElementById("confirmCancel");

    const closeButton =
        modal.querySelector(".close-btn");

    cancelButton.addEventListener(
        "click",
        closeModal,
    );

    closeButton.addEventListener(
        "click",
        closeModal,
    );

    modal
        .querySelector(".modal-backdrop")
        .addEventListener(
            "click",
            closeModal,
        );

    document.addEventListener(
        "keydown",
        (event) => {
            if (event.key === "Escape") {
                closeModal();
            }
        },
    );
}

function setupNavigation() {
    document
        .querySelectorAll(".nav-item")
        .forEach((item) => {
            item.addEventListener(
                "click",
                (event) => {
                    event.preventDefault();
                    navigateTo(item.dataset.page);
                },
            );
        });
}

function navigateTo(pageId) {
    document
        .querySelectorAll(".page")
        .forEach((page) => {
            page.classList.remove("active");
        });

    document
        .querySelectorAll(".nav-item")
        .forEach((item) => {
            item.classList.remove("active");
        });

    const target =
        document.getElementById(`page-${pageId}`);

    if (target) {
        target.classList.add("active");
    }

    document
        .querySelector(".sidebar")
        .classList.remove("open");

    history.replaceState(
        null,
        "",
        `#${pageId}`,
    );

    const activeItem =
        document.querySelector(
            `[data-page="${pageId}"]`,
        );

    if (activeItem) {
        activeItem.classList.add("active");
    }

    const titles = {
        dashboard: "Real-time Security Dashboard",
        analyzer: "Email Analyzer",
        threats: "Active Threats & Alerts",
        blocked: "Blocked Addresses",
        analytics: "Analytics & Insights",
        reports: "Reports & Export",
        settings: "Settings & Configuration",
    };

    document
        .getElementById("page-title")
        .textContent =
            titles[pageId] || "Dashboard";

    if (pageId === "threats") loadThreats();
    if (pageId === "blocked") loadBlockedSenders();
    if (pageId === "analytics") loadAnalytics();
    if (pageId === "reports") loadReports();
    if (pageId === "settings") loadSettings();
}

async function refreshDashboard() {
    try {
        const response =
            await fetch(`${API_BASE}/metrics`);

        const data =
            await response.json();

        if (data.success) {
            updateMetrics(data);
            updateCharts(data);
            loadRecentThreats();
        }
    } catch (error) {
        console.error(
            "Dashboard refresh error:",
            error,
        );

        showToast(
            "Failed to refresh dashboard",
            "error",
        );
    }
}

function updateMetrics(data) {
    countUp(
        "metricTotal",
        Number(data.total_analyzed) || 0,
    );

    countUp(
        "metricSafe",
        Number(data.safe) || 0,
    );

    countUp(
        "metricSuspicious",
        Number(data.suspicious) || 0,
    );

    countUp(
        "metricMalicious",
        Number(data.malicious) || 0,
    );

    countUp(
        "metricBlocked",
        Number(data.blocked) || 0,
    );

    countUp(
        "metricDetection",
        Number(data.detection_rate) || 0,
        "%",
    );

    document
        .getElementById("analyticsTotal")
        .textContent =
            formatNumber(data.total_analyzed);

    document
        .getElementById("analyticsRate")
        .textContent =
            Number(data.detection_rate).toFixed(1)
            + "%";

    document
        .getElementById("analyticsThreats")
        .textContent =
            formatNumber(data.threats);

    document
        .getElementById("analyticsBlocked")
        .textContent =
            formatNumber(data.blocked);
}

function updateCharts(data) {
    updateTimelineChart(
        data.timeline || [],
    );

    const attackDistribution =
        data.attack_dist || {};

    updateAttackTypesChart(
        attackDistribution,
    );

    updateAttackDistributionChart(
        attackDistribution,
    );

    updateClassificationChart({
        safe: Number(data.safe) || 0,
        suspicious: Number(data.suspicious) || 0,
        malicious: Number(data.malicious) || 0,
        other: Number(data.other) || 0,
    });

    updateThreatDistributionChart({
        safe: Number(data.safe) || 0,
        suspicious: Number(data.suspicious) || 0,
        malicious: Number(data.malicious) || 0,
        other: Number(data.other) || 0,
    });
}

async function checkMLStatus() {
    try {
        const response =
            await fetch(`${API_BASE}/health`);

        const data =
            await response.json();

        const statusDot =
            document.querySelector(".status-dot");

        const statusText =
            document.getElementById("statusText");

        if (data.email_ml_trained) {
            statusDot.style.background = "#10b981";
            statusText.textContent = "ML Trained";

            document
                .getElementById("modelStatusText")
                .textContent =
                    "Model trained and ready";
        } else {
            statusDot.style.background = "#f59e0b";
            statusText.textContent = "Training";

            document
                .getElementById("modelStatusText")
                .textContent =
                    "Training on real-time data...";
        }

        document
            .getElementById("mlModelStatus")
            .textContent =
                data.email_ml_trained
                    ? "Trained"
                    : "Training";

        document
            .getElementById("heroModel")
            .textContent =
                data.email_ml_trained
                    ? "Trained"
                    : "Learning";

    } catch (error) {
        console.error(
            "Health check error:",
            error,
        );
    }
}

async function loadRecentThreats() {
    try {
        const response =
            await fetch(
                `${API_BASE}/threats?limit=12`,
            );

        const data =
            await response.json();

        const container =
            document
                .getElementById(
                    "recentThreatsContainer",
                );

        drawRadar(
            data.success
                ? data.data
                : [],
        );

        if (
            !data.success
            || data.data.length === 0
        ) {
            container.innerHTML = `
                <div class="empty-state">
                    <i class="fas fa-inbox"></i>
                    <p>No threats detected</p>
                </div>
            `;
            return;
        }

        container.innerHTML =
            data.data
                .slice(0, 5)
                .map((threat) => `
                    <div class="threat-item">
                        <div class="threat-item-header">
                            <span
                                class="threat-item-title"
                            >
                                ${esc(threat.threat_type)}
                            </span>

                            <span
                                class="threat-item-time"
                            >
                                ${formatTime(threat.timestamp)}
                            </span>
                        </div>

                        <div class="threat-item-meta">
                            <div>
                                <strong>From:</strong>
                                ${esc(threat.email_from)}
                            </div>

                            <div>
                                <strong>Subject:</strong>
                                ${esc(threat.subject || "N/A")}
                            </div>

                            <div>
                                <strong>Confidence:</strong>
                                ${((threat.confidence || 0) * 100).toFixed(1)}%
                            </div>

                            <div>
                                <strong>Status:</strong>
                                ${
                                    threat.quarantined
                                        ? "Quarantined"
                                        : "Active"
                                }
                            </div>
                        </div>
                    </div>
                `)
                .join("");

    } catch (error) {
        console.error(
            "Load recent threats error:",
            error,
        );
    }
}

function destroyChart(chartName) {
    if (charts[chartName]) {
        charts[chartName].destroy();
        charts[chartName] = null;
    }
}

function updateTimelineChart(timeline) {
    const canvas =
        document.getElementById("timelineChart");

    if (!canvas) return;

    const labels =
        (timeline || []).map(
            (item) =>
                item.minute
                || item.time
                || "",
        );

    const values =
        (timeline || []).map(
            (item) =>
                Number(
                    item.cnt
                    || item.count
                    || 0,
                ),
        );

    destroyChart("timeline");

    charts.timeline = new Chart(canvas, {
        type: "line",
        data: {
            labels,
            datasets: [
                {
                    label: "Emails Analyzed",
                    data: values,
                    borderColor: "#0a7e8c",
                    backgroundColor:
                        "rgba(10, 126, 140, 0.15)",
                    tension: 0.4,
                    fill: true,
                    pointBackgroundColor: "#0a7e8c",
                    pointBorderColor: "#fff",
                    pointBorderWidth: 2,
                    pointRadius: 4,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    display: labels.length > 0,
                    position: "bottom",
                },
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0,
                    },
                },
                x: {
                    ticks: {
                        autoSkip: true,
                        maxTicksLimit: 12,
                    },
                },
            },
        },
    });
}

function updateAttackTypesChart(attackDistribution) {
    const canvas =
        document
            .getElementById("attackTypesChart");

    if (!canvas) return;

    const entries =
        Object.entries(
            attackDistribution || {},
        ).sort(
            (first, second) =>
                Number(second[1])
                - Number(first[1]),
        );

    const labels =
        entries.map(
            ([label]) => label,
        );

    const values =
        entries.map(
            ([, count]) =>
                Number(count) || 0,
        );

    destroyChart("attackTypes");

    charts.attackTypes = new Chart(canvas, {
        type: "bar",
        data: {
            labels,
            datasets: [
                {
                    label: "Count",
                    data: values,
                    backgroundColor: [
                        "#0a7e8c",
                        "#10b981",
                        "#f59e0b",
                        "#ef4444",
                        "#8b5cf6",
                        "#ec4899",
                        "#3b82f6",
                        "#14b8a6",
                    ],
                    borderRadius: 6,
                },
            ],
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    display: false,
                },
            },
            scales: {
                x: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0,
                    },
                },
            },
        },
    });
}

function updateClassificationChart(data) {
    const canvas =
        document
            .getElementById(
                "classificationChart",
            );

    if (!canvas) return;

    destroyChart("classification");

    charts.classification = new Chart(canvas, {
        type: "doughnut",
        data: {
            labels: [
                "Safe",
                "Suspicious",
                "Malicious",
                "Other",
            ],
            datasets: [
                {
                    data: [
                        Number(data.safe) || 0,
                        Number(data.suspicious) || 0,
                        Number(data.malicious) || 0,
                        Number(data.other) || 0,
                    ],
                    backgroundColor: [
                        "#10b981",
                        "#f59e0b",
                        "#ef4444",
                        "#6b7280",
                    ],
                    borderColor: "transparent",
                    borderWidth: 2,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    position: "bottom",
                },
            },
        },
    });
}

function updateThreatDistributionChart(data) {
    const canvas =
        document
            .getElementById(
                "threatDistributionChart",
            );

    if (!canvas) return;

    destroyChart("threatDistribution");

    charts.threatDistribution = new Chart(canvas, {
        type: "bar",
        data: {
            labels: [
                "Safe",
                "Suspicious",
                "Malicious",
                "Other",
            ],
            datasets: [
                {
                    label: "Emails",
                    data: [
                        Number(data.safe) || 0,
                        Number(data.suspicious) || 0,
                        Number(data.malicious) || 0,
                        Number(data.other) || 0,
                    ],
                    backgroundColor: [
                        "#10b981",
                        "#f59e0b",
                        "#ef4444",
                        "#6b7280",
                    ],
                    borderRadius: 6,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    display: false,
                },
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0,
                    },
                },
            },
        },
    });
}

async function loadAnalytics() {
    try {
        const trendResponse =
            await fetch(
                `${API_BASE}/stats/trend`,
            );

        const trendData =
            await trendResponse.json();

        if (trendData.success) {
            updateTrendChart(trendData);
        }

        const threatResponse =
            await fetch(
                `${API_BASE}/threats?limit=500`,
            );

        const threatData =
            await threatResponse.json();

        if (threatData.success) {
            const severityCounts = {
                high: 0,
                medium: 0,
                low: 0,
            };

            threatData.data.forEach(
                (threat) => {
                    const severity =
                        threat.severity
                        || "low";

                    if (
                        severityCounts[
                            severity
                        ] !== undefined
                    ) {
                        severityCounts[
                            severity
                        ] += 1;
                    }
                },
            );

            updateSeverityChart(
                severityCounts,
            );
        }
    } catch (error) {
        console.error(
            "Load analytics error:",
            error,
        );
    }
}

function updateTrendChart(data) {
    const canvas =
        document
            .getElementById("trendChart");

    if (!canvas) return;

    destroyChart("trend");

    charts.trend = new Chart(canvas, {
        type: "line",
        data: {
            labels: data.days,
            datasets: [
                {
                    label: "Safe",
                    data: data.data.safe,
                    borderColor: "#10b981",
                    backgroundColor:
                        "rgba(16, 185, 129, 0.1)",
                    tension: 0.4,
                    fill: true,
                },
                {
                    label: "Suspicious",
                    data: data.data.suspicious,
                    borderColor: "#f59e0b",
                    backgroundColor:
                        "rgba(245, 158, 11, 0.1)",
                    tension: 0.4,
                    fill: true,
                },
                {
                    label: "Malicious",
                    data: data.data.malicious,
                    borderColor: "#ef4444",
                    backgroundColor:
                        "rgba(239, 68, 68, 0.1)",
                    tension: 0.4,
                    fill: true,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    position: "bottom",
                },
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0,
                    },
                },
            },
        },
    });
}

function updateAttackDistributionChart(
    attackDistribution,
) {
    const canvas =
        document
            .getElementById(
                "attackDistributionChart",
            );

    if (!canvas) return;

    const entries =
        Object.entries(
            attackDistribution || {},
        ).sort(
            (first, second) =>
                Number(second[1])
                - Number(first[1]),
        );

    destroyChart("attackDistribution");

    charts.attackDistribution = new Chart(
        canvas,
        {
            type: "pie",
            data: {
                labels:
                    entries.map(
                        ([label]) => label,
                    ),
                datasets: [
                    {
                        data:
                            entries.map(
                                ([, count]) =>
                                    Number(count) || 0,
                            ),
                        backgroundColor: [
                            "#0a7e8c",
                            "#10b981",
                            "#f59e0b",
                            "#ef4444",
                            "#8b5cf6",
                            "#ec4899",
                            "#3b82f6",
                            "#14b8a6",
                        ],
                        borderColor: "transparent",
                        borderWidth: 2,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        position: "bottom",
                    },
                },
            },
        },
    );
}

function updateSeverityChart(data) {
    const canvas =
        document
            .getElementById("severityChart");

    if (!canvas) return;

    destroyChart("severity");

    charts.severity = new Chart(canvas, {
        type: "doughnut",
        data: {
            labels: [
                "High",
                "Medium",
                "Low",
            ],
            datasets: [
                {
                    data: [
                        Number(data.high) || 0,
                        Number(data.medium) || 0,
                        Number(data.low) || 0,
                    ],
                    backgroundColor: [
                        "#ef4444",
                        "#f59e0b",
                        "#3b82f6",
                    ],
                    borderColor: "transparent",
                    borderWidth: 2,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    position: "bottom",
                },
            },
        },
    });
}

async function handleAnalyzeEmail(event) {
    event.preventEvent;

    // Actual implementation:
    event.preventDefault();

    const formData = {
        from: document
            .getElementById("analyzeFrom")
            .value,
        to: document
            .getElementById("analyzeTo")
            .value,
        subject: document
            .getElementById("analyzeSubject")
            .value,
        content: document
            .getElementById("analyzeContent")
            .value,
        headers: document
            .getElementById("analyzeHeaders")
            .value,
    };

    if (
        !formData.from
        || !formData.to
        || !formData.subject
        || !formData.content
    ) {
        showToast(
            "Please fill in all required fields",
            "error",
        );
        return;
    }

    showLoading(
        "Analyzing email...",
    );

    try {
        const response = await fetch(
            `${API_BASE}/analyze`,
            {
                method: "POST",
                headers: {
                    "Content-Type":
                        "application/json",
                },
                body: JSON.stringify(
                    formData,
                ),
            },
        );

        const data =
            await response.json();

        hideLoading();

        if (data.success) {
            lastAnalyzedEmail = {
                ...data.analysis,
                email_from: formData.from,
            };

            displayAnalysisResult(
                data.analysis,
            );

            showToast(
                "Email analyzed successfully",
                "success",
            );

            document
                .getElementById("analyzeForm")
                .reset();

            refreshDashboard();

        } else {
            showToast(
                data.error
                || "Analysis failed",
                "error",
            );
        }

    } catch (error) {
        hideLoading();

        showToast(
            "Analysis error: "
            + error.message,
            "error",
        );
    }
}

function displayAnalysisResult(analysis) {
    const container =
        document
            .getElementById(
                "analysisResultContainer",
            );

    let classificationClass =
        "badge-info";

    if (
        analysis.classification
        === "safe"
    ) {
        classificationClass =
            "badge-success";

    } else if (
        analysis.classification
        === "suspicious"
    ) {
        classificationClass =
            "badge-warning";

    } else if (
        analysis.classification
        === "malicious"
    ) {
        classificationClass =
            "badge-danger";
    }

    document
        .getElementById(
            "resultClassification",
        )
        .innerHTML =
            `<span class="badge ${classificationClass}">
                ${analysis.classification.toUpperCase()}
            </span>`;

    document
        .getElementById("resultRisk")
        .textContent =
            (
                analysis.confidence
                * 100
            ).toFixed(1)
            + "%";

    document
        .getElementById("resultAttackType")
        .textContent =
            analysis.attack_type;

    document
        .getElementById("resultMethod")
        .textContent =
            analysis.method;

    document
        .getElementById("resultAnomaly")
        .innerHTML =
            analysis.anomaly
                ? '<i class="fas fa-check" style="color: #ef4444;"></i> Yes'
                : '<i class="fas fa-times" style="color: #10b981;"></i> No';

    document
        .getElementById("resultTimestamp")
        .textContent =
            new Date().toLocaleString();

    container
        .classList
        .remove("hidden");

    const resultCard =
        container.querySelector(
            ".result-card",
        );

    resultCard.removeAttribute(
        "data-verdict",
    );

    void resultCard.offsetWidth;

    resultCard.dataset.verdict =
        analysis.classification;

    container.scrollIntoView({
        behavior: "smooth",
        block: "nearest",
    });

    document
        .getElementById("blockSenderBtn")
        .onclick = () => {
            if (lastAnalyzedEmail) {
                blockSender(
                    lastAnalyzedEmail.email_from,
                );
            }
        };
}

async function loadThreats() {
    try {
        const response =
            await fetch(
                `${API_BASE}/threats?limit=100`,
            );

        const data =
            await response.json();

        const table =
            document
                .getElementById(
                    "threatsTableBody",
                );

        if (
            !data.success
            || data.data.length === 0
        ) {
            table.innerHTML = `
                <tr class="empty-row">
                    <td colspan="8">
                        <div class="empty-state">
                            <i class="fas fa-shield-halved"></i>
                            <p>No threats detected</p>
                        </div>
                    </td>
                </tr>
            `;
            document
                .getElementById(
                    "notificationBadge",
                )
                .textContent = "0";
            return;
        }

        table.innerHTML =
            data.data
                .map((threat) => `
                    <tr>
                        <td>
                            <strong>
                                ${esc(threat.email_from)}
                            </strong>
                        </td>

                        <td>
                            ${esc(threat.subject || "N/A")}
                        </td>

                        <td>
                            ${esc(threat.threat_type)}
                        </td>

                        <td>
                            <span
                                class="badge ${
                                    threat.severity === "high"
                                        ? "badge-danger"
                                        : "badge-warning"
                                }"
                            >
                                ${threat.severity
                                    .toUpperCase()}
                            </span>
                        </td>

                        <td>
                            ${
                                (
                                    (threat.confidence || 0)
                                    * 100
                                ).toFixed(1)
                            }%
                        </td>

                        <td>
                            ${
                                threat.quarantined
                                    ? '<span style="color: #10b981;">Quarantined</span>'
                                    : '<span style="color: #f59e0b;">Active</span>'
                            }
                        </td>

                        <td>
                            ${formatTime(
                                threat.timestamp,
                            )}
                        </td>

                        <td>
                            ${
                                !threat.quarantined
                                    ? `
                                        <button
                                            class="btn btn-sm btn-danger"
                                            onclick="
                                                quarantineThreat(
                                                    ${threat.id}
                                                )
                                            "
                                        >
                                            Quarantine
                                        </button>
                                    `
                                    : ""
                            }
                        </td>
                    </tr>
                `)
                .join("");

        document
            .getElementById(
                "notificationBadge",
            )
            .textContent =
                String(
                    data.data.length,
                );

        applySearch();

    } catch (error) {
        console.error(
            "Load threats error:",
            error,
        );

        showToast(
            "Failed to load threats",
            "error",
        );
    }
}

async function quarantineThreat(threatId) {
    try {
        const response =
            await fetch(
                `${API_BASE}/threats/${threatId}/quarantine`,
                {
                    method: "POST",
                },
            );

        const data =
            await response.json();

        if (data.success) {
            showToast(
                "Threat quarantined",
                "success",
            );

            loadThreats();
            refreshDashboard();

        } else {
            showToast(
                "Failed to quarantine threat",
                "error",
            );
        }

    } catch (error) {
        showToast(
            "Quarantine error",
            "error",
        );
    }
}

async function loadBlockedSenders() {
    try {
        const response =
            await fetch(
                `${API_BASE}/blocked`,
            );

        const data =
            await response.json();

        const table =
            document
                .getElementById(
                    "blockedTableBody",
                );

        if (
            !data.success
            || data.data.length === 0
        ) {
            table.innerHTML = `
                <tr class="empty-row">
                    <td colspan="5">
                        <div class="empty-state">
                            <i class="fas fa-inbox"></i>
                            <p>No blocked senders</p>
                        </div>
                    </td>
                </tr>
            `;
            return;
        }

        table.innerHTML =
            data.data
                .map((sender) => `
                    <tr>
                        <td>
                            <strong>
                                ${esc(sender.email_from)}
                            </strong>
                        </td>

                        <td>
                            ${esc(sender.reason)}
                        </td>

                        <td>
                            ${esc(sender.method)}
                        </td>

                        <td>
                            ${formatTime(
                                sender.timestamp,
                            )}
                        </td>

                        <td>
                            <button
                                class="
                                    btn
                                    btn-sm
                                    btn-secondary
                                "
                                data-unblock="${esc(
                                    sender.email_from,
                                )}"
                            >
                                Unblock
                            </button>
                        </td>
                    </tr>
                `)
                .join("");

    } catch (error) {
        console.error(
            "Load blocked senders error:",
            error,
        );

        showToast(
            "Failed to load blocked senders",
            "error",
        );
    }
}

async function handleBlockEmail() {
    const emailAddress =
        document
            .getElementById("blockEmailInput")
            .value
            .trim();

    if (
        !emailAddress
        || !isValidEmail(emailAddress)
    ) {
        showToast(
            "Please enter a valid email address",
            "error",
        );
        return;
    }

    await blockSender(
        emailAddress,
    );
}

async function blockSender(emailAddress) {
    try {
        const response =
            await fetch(
                `${API_BASE}/block`,
                {
                    method: "POST",
                    headers: {
                        "Content-Type":
                            "application/json",
                    },
                    body: JSON.stringify({
                        email: emailAddress,
                    }),
                },
            );

        const data =
            await response.json();

        if (data.success) {
            showToast(
                `${emailAddress} blocked successfully`,
                "success",
            );

            document
                .getElementById(
                    "blockEmailInput",
                )
                .value = "";

            loadBlockedSenders();
            refreshDashboard();

        } else {
            showToast(
                data.error
                || "Block failed",
                "error",
            );
        }

    } catch (error) {
        showToast(
            "Block error: "
            + error.message,
            "error",
        );
    }
}

async function unblockSender(emailAddress) {
    try {
        const response =
            await fetch(
                `${API_BASE}/blocked/${
                    encodeURIComponent(
                        emailAddress,
                    )
                }`,
                {
                    method: "DELETE",
                },
            );

        const data =
            await response.json();

        if (data.success) {
            showToast(
                `${emailAddress} unblocked`,
                "success",
            );

            loadBlockedSenders();
            refreshDashboard();

        } else {
            showToast(
                "Unblock failed",
                "error",
            );
        }

    } catch (error) {
        showToast(
            "Unblock error",
            "error",
        );
    }
}

async function loadReports() {
    try {
        const response =
            await fetch(
                `${API_BASE}/reports/daily`,
            );

        const data =
            await response.json();

        if (data.success) {
            displayReportPreview(
                data.report,
            );
        }

    } catch (error) {
        console.error(
            "Load reports error:",
            error,
        );
    }
}

function displayReportPreview(report) {
    const preview =
        document
            .getElementById(
                "reportPreview",
            );

    preview.innerHTML = `
        <div>
            <h4 style="margin-bottom: 16px;">
                Daily Security Report
            </h4>

            <div
                style="
                    display: grid;
                    grid-template-columns:
                        repeat(2, 1fr);
                    gap: 16px;
                "
            >
                ${reportMetric(
                    "Total Analyzed",
                    report.email_statistics
                        .total_analyzed,
                )}

                ${reportMetric(
                    "Safe",
                    report.email_statistics.safe,
                    "#10b981",
                )}

                ${reportMetric(
                    "Suspicious",
                    report.email_statistics.suspicious,
                    "#f59e0b",
                )}

                ${reportMetric(
                    "Malicious",
                    report.email_statistics.malicious,
                    "#ef4444",
                )}

                ${reportMetric(
                    "Total Threats",
                    report.threat_statistics
                        .total_threats,
                )}

                ${reportMetric(
                    "Quarantined",
                    report.threat_statistics
                        .quarantined,
                )}
            </div>

            <div
                style="
                    margin-top: 16px;
                    padding: 12px;
                    background: var(--panel-2);
                    border-radius: 8px;
                "
            >
                <div
                    style="
                        font-size: 12px;
                        color: var(--muted);
                        margin-bottom: 4px;
                    "
                >
                    Generated
                </div>

                <div>
                    ${new Date(
                        report.generated_at,
                    ).toLocaleString()}
                </div>
            </div>
        </div>
    `;
}

function reportMetric(label, value, color) {
    return `
        <div
            style="
                padding: 12px;
                background: var(--panel-2);
                border-radius: 8px;
            "
        >
            <div
                style="
                    font-size: 12px;
                    color: var(--muted);
                    margin-bottom: 4px;
                "
            >
                ${esc(label)}
            </div>

            <div
                style="
                    font-size: 24px;
                    font-weight: 700;
                    ${color ? `color: ${color};` : ""}
                "
            >
                ${Number(value) || 0}
            </div>
        </div>
    `;
}

async function generatePDFReport() {
    showLoading(
        "Generating PDF report...",
    );

    try {
        const response =
            await fetch(
                `${API_BASE}/reports/daily`,
            );

        const data =
            await response.json();

        hideLoading();

        if (!data.success) {
            showToast(
                "Failed to generate report",
                "error",
            );
            return;
        }

        const report =
            data.report;

        const element =
            document.createElement("div");

        element.innerHTML = `
            <div
                style="
                    font-family: Arial;
                    padding: 40px;
                    line-height: 1.6;
                "
            >
                <h1 style="text-align:center;">
                    Email Security Shield
                </h1>

                <h2
                    style="
                        text-align:center;
                        color:#666;
                        margin-bottom:30px;
                    "
                >
                    Daily Security Report
                </h2>

                ${pdfTable(
                    "Summary",
                    [
                        ["Total Analyzed",
                            report.email_statistics
                                .total_analyzed],
                        ["Safe",
                            report.email_statistics.safe],
                        ["Suspicious",
                            report.email_statistics.suspicious],
                        ["Malicious",
                            report.email_statistics.malicious],
                    ],
                )}

                ${pdfTable(
                    "Threat Statistics",
                    [
                        ["Total Threats",
                            report.threat_statistics
                                .total_threats],
                        ["High Severity",
                            report.threat_statistics
                                .by_severity.high],
                        ["Quarantined",
                            report.threat_statistics
                                .quarantined],
                    ],
                )}

                <p>
                    Generated:
                    ${new Date(
                        report.generated_at,
                    ).toLocaleString()}
                </p>

                <p>
                    Model Status:
                    ${report.model_status}
                </p>
            </div>
        `;

        html2pdf()
            .set({
                margin: 10,
                filename:
                    `ESS_Report_${
                        new Date()
                            .toISOString()
                            .split("T")[0]
                    }.pdf`,
                image: {
                    type: "jpeg",
                    quality: 0.98,
                },
                html2canvas: {
                    scale: 2,
                },
                jsPDF: {
                    orientation: "portrait",
                    unit: "mm",
                    format: "a4",
                },
            })
            .from(element)
            .save();

        showToast(
            "PDF report downloaded",
            "success",
        );

    } catch (error) {
        hideLoading();

        showToast(
            "Failed to generate PDF",
            "error",
        );
    }
}

function pdfTable(title, rows) {
    const body =
        rows
            .map(
                ([label, value], index) => `
                    <tr
                        style="${
                            index % 2 === 1
                                ? "background:#f5f5f5;"
                                : ""
                        }"
                    >
                        <td
                            style="
                                padding:8px;
                                border:1px solid #ddd;
                            "
                        >
                            <strong>
                                ${esc(label)}
                            </strong>
                        </td>

                        <td
                            style="
                                padding:8px;
                                border:1px solid #ddd;
                            "
                        >
                            ${esc(value)}
                        </td>
                    </tr>
                `,
            )
            .join("");

    return `
        <div style="margin-bottom:30px;">
            <h3>${esc(title)}</h3>

            <table
                style="
                    width:100%;
                    border-collapse:collapse;
                "
            >
                ${body}
            </table>
        </div>
    `;
}

async function exportToCSV() {
    showLoading(
        "Exporting to CSV...",
    );

    try {
        const response =
            await fetch(
                `${API_BASE}/emails?limit=10000`,
            );

        const data =
            await response.json();

        hideLoading();

        if (
            !data.success
            || data.data.length === 0
        ) {
            showToast(
                "No data to export",
                "error",
            );
            return;
        }

        const header = [
            "Timestamp",
            "From",
            "To",
            "Subject",
            "Classification",
            "Risk Score",
            "Confidence",
            "Method",
        ];

        const rows =
            data.data.map((emailRow) => [
                emailRow.timestamp,
                `"${emailRow.email_from}"`,
                `"${emailRow.email_to}"`,
                `"${emailRow.subject}"`,
                emailRow.classification,
                emailRow.risk_score,
                emailRow.confidence,
                emailRow.method,
            ]);

        const csv =
            [
                header.join(","),
                ...rows.map(
                    (row) =>
                        row.join(","),
                ),
            ].join("\n");

        downloadFile(
            csv,
            `ESS_Export_${
                new Date()
                    .toISOString()
                    .split("T")[0]
            }.csv`,
            "text/csv",
        );

        showToast(
            `Exported ${data.data.length} records`,
            "success",
        );

    } catch (error) {
        hideLoading();

        showToast(
            "Export failed",
            "error",
        );
    }
}

async function exportToJSON() {
    showLoading(
        "Exporting to JSON...",
    );

    try {
        const response =
            await fetch(
                `${API_BASE}/emails?limit=10000`,
            );

        const data =
            await response.json();

        hideLoading();

        if (
            !data.success
            || data.data.length === 0
        ) {
            showToast(
                "No data to export",
                "error",
            );
            return;
        }

        downloadFile(
            JSON.stringify(
                data.data,
                null,
                2,
            ),
            `ESS_Export_${
                new Date()
                    .toISOString()
                    .split("T")[0]
            }.json`,
            "application/json",
        );

        showToast(
            `Exported ${data.data.length} records`,
            "success",
        );

    } catch (error) {
        hideLoading();

        showToast(
            "Export failed",
            "error",
        );
    }
}

async function loadSettings() {
    try {
        const response =
            await fetch(
                `${API_BASE}/health`,
            );

        const data =
            await response.json();

        document
            .getElementById("dbStatus")
            .textContent =
                "Connected";

        document
            .getElementById("mlModelStatus")
            .textContent =
                data.email_ml_trained
                    ? "Trained"
                    : "Training";

    } catch (error) {
        document
            .getElementById("dbStatus")
            .textContent =
                "Error";
    }

    loadImapMonitors();
}

async function trainModel() {
    const button =
        document.getElementById("trainModelBtn")
        || document.getElementById("trainMLBtn");

    const status =
        document
            .getElementById("trainingStatus");

    button.disabled = true;

    if (status) {
        status.classList.remove("hidden");
        status.className =
            "status-box loading";
        status.textContent =
            "Training model...";
    }

    showLoading(
        "Training ML model...",
    );

    try {
        const response =
            await fetch(
                `${API_BASE}/ml/train`,
                {
                    method: "POST",
                },
            );

        const data =
            await response.json();

        hideLoading();

        if (data.success) {
            if (status) {
                status.className =
                    "status-box success";
                status.textContent =
                    data.message;
            }

            showToast(
                "Model trained successfully",
                "success",
            );

            checkMLStatus();
            refreshDashboard();

        } else {
            if (status) {
                status.className =
                    "status-box error";
                status.textContent =
                    data.message;
            }

            showToast(
                data.message
                || "Training failed",
                "error",
            );
        }

    } catch (error) {
        hideLoading();

        if (status) {
            status.className =
                "status-box error";
            status.textContent =
                "Training error";
        }

        showToast(
            "Training error",
            "error",
        );

    } finally {
        button.disabled = false;
    }
}

async function handleSystemReset() {
    showConfirmModal(
        "Reset System",
        "This will delete all emails, threats, "
        + "blocked addresses and monitor settings.",
        async () => {
            showLoading(
                "Resetting system...",
            );

            try {
                const response =
                    await fetch(
                        `${API_BASE}/reset`,
                        {
                            method: "POST",
                        },
                    );

                const data =
                    await response.json();

                hideLoading();

                if (data.success) {
                    showToast(
                        "System reset complete",
                        "success",
                    );

                    setTimeout(
                        () => {
                            location.reload();
                        },
                        1500,
                    );

                } else {
                    showToast(
                        data.error
                        || "Reset failed",
                        "error",
                    );
                }

            } catch (error) {
                hideLoading();

                showToast(
                    "Reset error",
                    "error",
                );
            }
        },
    );
}

function showConfirmModal(
    title,
    message,
    onConfirm,
) {
    document
        .getElementById("confirmTitle")
        .textContent = title;

    document
        .getElementById("confirmMessage")
        .textContent = message;

    const confirmButton =
        document
            .getElementById(
                "confirmConfirm",
            );

    confirmButton.onclick =
        () => {
            closeModal();
            onConfirm();
        };

    document
        .getElementById("confirmModal")
        .classList
        .remove("hidden");
}

function closeModal() {
    document
        .getElementById("confirmModal")
        .classList
        .add("hidden");
}

function showToast(
    message,
    type = "info",
    duration = 3000,
) {
    const container =
        document
            .getElementById(
                "toastContainer",
            );

    const toast =
        document.createElement("div");

    toast.className =
        `toast ${type}`;

    const icons = {
        success:
            '<i class="fas fa-check-circle"></i>',
        error:
            '<i class="fas fa-exclamation-circle"></i>',
        info:
            '<i class="fas fa-info-circle"></i>',
        warning:
            '<i class="fas fa-triangle-exclamation"></i>',
    };

    toast.innerHTML =
        `${icons[type] || ""} ${esc(message)}`;

    container.appendChild(toast);

    setTimeout(() => {
        toast.classList.add(
            "removing",
        );

        setTimeout(
            () => toast.remove(),
            300,
        );
    }, duration);
}

function showLoading(
    text = "Processing...",
) {
    document
        .getElementById("loadingSpinner")
        .classList
        .remove("hidden");

    document
        .getElementById("loadingText")
        .textContent = text;
}

function hideLoading() {
    document
        .getElementById("loadingSpinner")
        .classList
        .add("hidden");
}

function formatNumber(number) {
    if (!number) return "0";

    return Number(number)
        .toLocaleString();
}

function formatTime(timestamp) {
    if (!timestamp) return "--";

    return new Date(timestamp)
        .toLocaleString(
            "en-US",
            {
                month: "short",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
            },
        );
}

function isValidEmail(emailAddress) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/
        .test(emailAddress);
}

function downloadFile(
    content,
    filename,
    mimeType,
) {
    const blob =
        new Blob(
            [content],
            {
                type: mimeType,
            },
        );

    const url =
        window.URL.createObjectURL(
            blob,
        );

    const link =
        document.createElement("a");

    link.href = url;
    link.download = filename;

    document.body.appendChild(
        link,
    );

    link.click();

    document.body.removeChild(
        link,
    );

    window.URL.revokeObjectURL(
        url,
    );
}

async function loadImapMonitors() {
    try {
        const response =
            await fetch(
                `${API_BASE}/imap/monitors`,
            );

        const data =
            await response.json();

        const list =
            document
                .getElementById(
                    "imapMonitorsList",
                );

        const table =
            document
                .getElementById(
                    "imapMonitorsTable",
                );

        if (
            !data.success
            || !data.monitors
            || data.monitors.length === 0
        ) {
            list.style.display =
                "none";
            return;
        }

        list.style.display =
            "block";

        table.innerHTML =
            data.monitors
                .map((monitor) => `
                    <div
                        style="
                            display:flex;
                            align-items:center;
                            justify-content:
                                space-between;
                            padding:12px 16px;
                            background:
                                var(--panel-2);
                            border-radius:
                                var(--r-sm);
                            margin-bottom:8px;
                            border-left:3px solid ${
                                monitor.status === "active"
                                    ? "var(--safe)"
                                    : "var(--muted)"
                            };
                        "
                    >
                        <div>
                            <div
                                style="
                                    font-weight:600;
                                    font-size:14px;
                                "
                            >
                                ${esc(
                                    monitor.email_address,
                                )}
                            </div>

                            <div
                                style="
                                    font-size:12px;
                                    color:
                                        var(--muted);
                                    margin-top:2px;
                                "
                            >
                                ${
                                    monitor.status
                                    === "active"
                                        ? '<span style="color:var(--safe);">Active</span>'
                                        : '<span>Inactive</span>'
                                }

                                ·
                                ${
                                    monitor.analyzed_count
                                    || 0
                                }
                                emails analyzed

                                ${
                                    monitor.last_check
                                        ? `· Last check: ${
                                            formatTime(
                                                monitor.last_check,
                                            )
                                        }`
                                        : ""
                                }
                            </div>
                        </div>

                        <button
                            class="
                                btn
                                btn-sm
                                btn-danger
                            "
                            data-stop="${esc(
                                monitor.email_address,
                            )}"
                        >
                            Stop
                        </button>
                    </div>
                `)
                .join("");

    } catch (error) {
        console.error(
            "Load IMAP monitors error:",
            error,
        );
    }
}

async function connectImap() {
    const emailAddress =
        document
            .getElementById("imapEmail")
            .value
            .trim();

    const password =
        document
            .getElementById("imapPassword")
            .value
            .trim();

    const status =
        document
            .getElementById(
                "imapMonitorStatus",
            );

    const button =
        document
            .getElementById(
                "connectImapBtn",
            );

    if (
        !emailAddress
        || !isValidEmail(emailAddress)
    ) {
        showToast(
            "Please enter a valid Gmail address",
            "error",
        );
        return;
    }

    if (!password) {
        showToast(
            "Please enter your App Password",
            "error",
        );
        return;
    }

    button.disabled = true;

    status.classList.remove(
        "hidden",
    );

    status.className =
        "status-box loading";

    status.innerHTML =
        '<i class="fas fa-spinner fa-spin"></i>'
        + " Connecting to Gmail...";

    try {
        const response =
            await fetch(
                `${API_BASE}/imap/monitors`,
                {
                    method: "POST",
                    headers: {
                        "Content-Type":
                            "application/json",
                    },
                    body: JSON.stringify({
                        email: emailAddress,
                        password,
                        imap_server:
                            "imap.gmail.com",
                    }),
                },
            );

        const data =
            await response.json();

        if (data.success) {
            status.className =
                "status-box success";

            status.innerHTML =
                `<i class="fas fa-check-circle"></i>
                 Connected! Monitoring
                 <strong>${esc(
                     emailAddress,
                 )}</strong>.`;

            document
                .getElementById("imapEmail")
                .value = "";

            document
                .getElementById("imapPassword")
                .value = "";

            showToast(
                `Gmail monitor started for ${emailAddress}`,
                "success",
            );

            loadImapMonitors();

        } else {
            status.className =
                "status-box error";

            status.innerHTML =
                `<i class="fas fa-exclamation-circle"></i>
                 ${esc(
                     data.error
                     || "Connection failed",
                 )}`;

            showToast(
                "Connection failed",
                "error",
            );
        }

    } catch (error) {
        status.className =
            "status-box error";

        status.innerHTML =
            `<i class="fas fa-exclamation-circle"></i>
             ${esc(error.message)}`;

        showToast(
            "Connection error",
            "error",
        );

    } finally {
        button.disabled =
            false;
    }
}

async function stopImapMonitor(
    emailAddress,
) {
    try {
        const response =
            await fetch(
                `${API_BASE}/imap/monitors/${
                    encodeURIComponent(
                        emailAddress,
                    )
                }`,
                {
                    method: "DELETE",
                },
            );

        const data =
            await response.json();

        if (data.success) {
            showToast(
                `Monitor stopped for ${emailAddress}`,
                "success",
            );

            loadImapMonitors();

        } else {
            showToast(
                "Failed to stop monitor",
                "error",
            );
        }

    } catch (error) {
        showToast(
            "Error stopping monitor",
            "error",
        );
    }
}

console.log(
    "Email Security Shield frontend loaded",
);