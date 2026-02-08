/**
 * Mock Vulnerability Database (CVE Library)
 * Maps package names and versions to security vulnerabilities
 */

const VULN_DB = {
    "express": [
        {
            version: "< 4.17.1",
            cve: "CVE-2020-7699",
            severity: "HIGH",
            score: 7.5,
            description: "Parameter pollution in query parser",
            fixVersion: "4.17.1",
            isBreaking: false,
            maintained: "Yes"
        }
    ],
    "lodash": [
        {
            version: "< 4.17.21",
            cve: "CVE-2021-23337",
            severity: "CRITICAL",
            score: 9.8,
            description: "Command injection via template function",
            fixVersion: "4.17.21",
            isBreaking: false,
            maintained: "Yes"
        },
        {
            version: "< 4.17.15",
            cve: "CVE-2019-10744",
            severity: "HIGH",
            score: 7.2,
            description: "Prototype pollution in defaultsDeep",
            fixVersion: "4.17.15",
            isBreaking: false,
            maintained: "Yes"
        }
    ],
    "jsonwebtoken": [
        {
            version: "< 9.0.0",
            cve: "CVE-2022-23529",
            severity: "CRITICAL",
            score: 9.8,
            description: "Insecure default algorithms allowed",
            fixVersion: "9.0.0",
            isBreaking: true,
            maintained: "Yes"
        }
    ],
    "axios": [
        {
            version: "< 1.6.0",
            cve: "CVE-2023-45853",
            severity: "CRITICAL",
            score: 9.8,
            description: "Full SSRF in Axios Proxy",
            fixVersion: "1.6.0",
            isBreaking: false,
            maintained: "Yes"
        }
    ],
    "moment": [
        {
            version: "< 2.29.4",
            cve: "CVE-2022-31129",
            severity: "HIGH",
            score: 7.5,
            description: "ReDOS in parsing long date strings",
            fixVersion: "2.29.4",
            isBreaking: false,
            maintained: "No (Legacy)"
        }
    ]
};

class ScannerEngine {
    constructor() {
        this.vulnDb = VULN_DB;
        this.lastScanResults = null;
    }

    /**
     * Parse semver version string to compare
     */
    parseVersion(versionStr) {
        const clean = versionStr.replace(/[^0-9.]/g, '');
        const parts = clean.split('.').map(p => parseInt(p, 10) || 0);
        return { major: parts[0] || 0, minor: parts[1] || 0, patch: parts[2] || 0 };
    }

    /**
     * Check if version is vulnerable based on constraint
     */
    isVulnerable(installedVersion, constraint) {
        // Parse constraint like "< 4.17.21"
        const match = constraint.match(/([<>=]+)\s*(\d+\.\d+\.\d+)/);
        if (!match) return false;

        const [, operator, targetVersion] = match;
        const installed = this.parseVersion(installedVersion);
        const target = this.parseVersion(targetVersion);

        const installedNum = installed.major * 10000 + installed.minor * 100 + installed.patch;
        const targetNum = target.major * 10000 + target.minor * 100 + target.patch;

        switch (operator) {
            case '<': return installedNum < targetNum;
            case '<=': return installedNum <= targetNum;
            case '>': return installedNum > targetNum;
            case '>=': return installedNum >= targetNum;
            default: return false;
        }
    }

    /**
     * Scan a dependency list for vulnerabilities
     * @param {Array} dependencies List of { name, version, depth, isDirect }
     */
    scan(dependencies) {
        const results = [];
        let totalRisk = 0;

        dependencies.forEach(dep => {
            const vulnerabilities = this.vulnDb[dep.name] || [];
            const found = vulnerabilities.filter(v => this.isVulnerable(dep.version, v.version));

            if (found.length > 0) {
                found.forEach(v => {
                    // Calculate adjusted risk score
                    const depth = dep.depth || 1;
                    const adjustedRisk = this.calculateAdjustedRisk(v.score, depth);

                    results.push({
                        package: dep.name,
                        version: dep.version,
                        depth: depth,
                        isDirect: dep.isDirect || (depth === 1),
                        ...v,
                        adjustedRisk,
                        path: dep.path || `my-app → ${dep.name}`
                    });
                    totalRisk += adjustedRisk;
                });
            }
        });

        const scanResult = {
            vulnerabilities: results,
            riskScore: Math.min(100, Math.round(totalRisk * 10)),
            scanTime: new Date().toISOString(),
            scanId: Date.now().toString(36)
        };

        // Store for diffing
        this.lastScanResults = scanResult;

        return scanResult;
    }

    /**
     * Calculate adjusted risk: CVSS × Reachability × (1/depth)
     */
    calculateAdjustedRisk(cvss, depth) {
        const depthMultiplier = 1 / Math.max(1, depth);
        return Math.round((cvss * depthMultiplier) * 10) / 10;
    }

    /**
     * Compare current scan with previous scan
     */
    diffWithLastScan(currentResults) {
        if (!this.lastScanResults) {
            return {
                newVulns: currentResults.vulnerabilities,
                resolvedVulns: [],
                newCritical: currentResults.vulnerabilities.filter(v => v.severity === 'CRITICAL').length,
                newHigh: currentResults.vulnerabilities.filter(v => v.severity === 'HIGH').length,
                resolved: 0
            };
        }

        const lastCVEs = new Set(this.lastScanResults.vulnerabilities.map(v => v.cve));
        const currentCVEs = new Set(currentResults.vulnerabilities.map(v => v.cve));

        const newVulns = currentResults.vulnerabilities.filter(v => !lastCVEs.has(v.cve));
        const resolvedVulns = this.lastScanResults.vulnerabilities.filter(v => !currentCVEs.has(v.cve));

        return {
            newVulns,
            resolvedVulns,
            newCritical: newVulns.filter(v => v.severity === 'CRITICAL').length,
            newHigh: newVulns.filter(v => v.severity === 'HIGH').length,
            resolved: resolvedVulns.length
        };
    }
}

module.exports = { ScannerEngine, VULN_DB };
