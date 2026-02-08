/**
 * KMP Engine - Knuth-Morris-Pratt Pattern Matching
 * Powers: Intrusion Detection System (IDS), Threat signature scanning
 */

class KMPMatcher {
    constructor() {
        this.patterns = new Map(); // Store threat signatures
        this.matchHistory = [];
    }

    /**
     * Compute the LPS (Longest Proper Prefix which is also Suffix) array
     * This is the core preprocessing step of KMP algorithm
     */
    computeLPSArray(pattern) {
        const lps = new Array(pattern.length).fill(0);
        let length = 0;
        let i = 1;

        while (i < pattern.length) {
            if (pattern[i] === pattern[length]) {
                length++;
                lps[i] = length;
                i++;
            } else {
                if (length !== 0) {
                    length = lps[length - 1];
                } else {
                    lps[i] = 0;
                    i++;
                }
            }
        }

        return lps;
    }

    /**
     * KMP Search algorithm with step-by-step tracking for visualization
     */
    search(text, pattern) {
        const n = text.length;
        const m = pattern.length;
        const lps = this.computeLPSArray(pattern);

        const steps = [];
        const matches = [];
        let i = 0; // text index
        let j = 0; // pattern index

        while (i < n) {
            steps.push({
                textIndex: i,
                patternIndex: j,
                textChar: text[i],
                patternChar: pattern[j],
                match: text[i] === pattern[j],
                comparing: true
            });

            if (pattern[j] === text[i]) {
                i++;
                j++;
            }

            if (j === m) {
                // Pattern found
                const matchPos = i - j;
                matches.push({
                    position: matchPos,
                    matchedText: text.substring(matchPos, matchPos + m)
                });

                steps.push({
                    textIndex: i - m,
                    patternIndex: 0,
                    found: true,
                    position: matchPos
                });

                j = lps[j - 1];
            } else if (i < n && pattern[j] !== text[i]) {
                if (j !== 0) {
                    j = lps[j - 1];
                } else {
                    i++;
                }
            }
        }

        return {
            pattern,
            text: text.length > 100 ? text.substring(0, 100) + '...' : text,
            matches,
            matchCount: matches.length,
            steps,
            lpsArray: lps
        };
    }

    /**
     * Add a threat signature/pattern
     */
    addPattern(name, pattern, severity = 'MEDIUM', description = '') {
        this.patterns.set(name, {
            pattern,
            severity,
            description,
            addedAt: Date.now()
        });

        return { success: true, name, pattern };
    }

    /**
     * Scan text/packet for all known threat patterns
     */
    scanForThreats(content) {
        const threats = [];

        for (const [name, data] of this.patterns) {
            const result = this.search(content, data.pattern);

            if (result.matchCount > 0) {
                threats.push({
                    threatName: name,
                    pattern: data.pattern,
                    severity: data.severity,
                    description: data.description,
                    matches: result.matches,
                    matchCount: result.matchCount
                });
            }
        }

        const scanResult = {
            scannedAt: Date.now(),
            contentLength: content.length,
            threatsFound: threats.length,
            threats,
            status: threats.length > 0 ? 'THREATS_DETECTED' : 'CLEAN'
        };

        this.matchHistory.push(scanResult);
        return scanResult;
    }

    /**
     * Get all registered patterns
     */
    getPatterns() {
        return Array.from(this.patterns.entries()).map(([name, data]) => ({
            name,
            ...data
        }));
    }

    /**
     * Create sample threat signatures
     */
    static createSamplePatterns() {
        const matcher = new KMPMatcher();

        // Common attack signatures
        matcher.addPattern('SQL_INJECTION', "' OR '1'='1", 'HIGH', 'SQL injection attempt');
        matcher.addPattern('XSS_SCRIPT', '<script>', 'HIGH', 'Cross-site scripting attempt');
        matcher.addPattern('SHELL_EXEC', '/bin/bash', 'CRITICAL', 'Shell execution attempt');
        matcher.addPattern('DIR_TRAVERSAL', '../../../', 'MEDIUM', 'Directory traversal attempt');
        matcher.addPattern('CMD_INJECTION', '&& rm -rf', 'CRITICAL', 'Command injection attempt');
        matcher.addPattern('PHP_INCLUDE', 'php://input', 'HIGH', 'PHP stream injection');
        matcher.addPattern('MALWARE_SIG', 'EICAR-STANDARD', 'CRITICAL', 'Known malware signature');

        return matcher;
    }
}

module.exports = { KMPMatcher };
