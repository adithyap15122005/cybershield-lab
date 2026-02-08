const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3002/api';

async function fetchAPI<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        headers: {
            'Content-Type': 'application/json',
            ...options.headers,
        },
        ...options,
    });

    if (!response.ok) {
        throw new Error(`API Error: ${response.status}`);
    }

    return response.json();
}

// Malware API
export const malwareAPI = {
    getNetwork: () => fetchAPI('/malware/network'),
    startInfection: (startNode?: string) =>
        fetchAPI('/malware/infect', {
            method: 'POST',
            body: JSON.stringify({ startNode }),
        }),
    nextStep: (lateralMoveProb?: number) =>
        fetchAPI('/malware/step', {
            method: 'POST',
            body: JSON.stringify({ lateralMoveProb }),
        }),
    isolateNode: (nodeId: string) =>
        fetchAPI('/malware/isolate', {
            method: 'POST',
            body: JSON.stringify({ nodeId }),
        }),
    patchNode: (nodeId: string) =>
        fetchAPI('/malware/patch', {
            method: 'POST',
            body: JSON.stringify({ nodeId }),
        }),
    reset: () => fetchAPI('/malware/reset', { method: 'POST' }),
    getStatus: () => fetchAPI('/malware/status'),
};

// Logs API
export const logsAPI = {
    getAll: () => fetchAPI('/logs'),
    add: (event: string, user?: string, details?: object) =>
        fetchAPI('/logs', {
            method: 'POST',
            body: JSON.stringify({ event, user, details }),
        }),
    verify: () => fetchAPI('/logs/verify'),
    tamper: (index: number, newData?: object) =>
        fetchAPI('/logs/tamper', {
            method: 'POST',
            body: JSON.stringify({ index, newData }),
        }),
    getVisualization: () => fetchAPI('/logs/visualization'),
};

// IDS API
export const idsAPI = {
    getPatterns: () => fetchAPI('/ids/patterns'),
    scan: (content: string, packetId?: string) =>
        fetchAPI('/ids/scan', {
            method: 'POST',
            body: JSON.stringify({ content, packetId }),
        }),
    search: (text: string, pattern: string) =>
        fetchAPI('/ids/search', {
            method: 'POST',
            body: JSON.stringify({ text, pattern }),
        }),
};

// Firewall API
export const firewallAPI = {
    getRules: () => fetchAPI('/firewall/rules'),
    checkIP: (ip: string) =>
        fetchAPI('/firewall/check', {
            method: 'POST',
            body: JSON.stringify({ ip }),
        }),
    addRule: (ip: string, rule: 'ALLOW' | 'BLOCK', reason?: string) =>
        fetchAPI('/firewall/rules', {
            method: 'POST',
            body: JSON.stringify({ ip, rule, reason }),
        }),
    getVisualization: () => fetchAPI('/firewall/visualization'),
};

// DDoS API
export const ddosAPI = {
    logRequest: (ip?: string, metadata?: object) =>
        fetchAPI('/ddos/request', {
            method: 'POST',
            body: JSON.stringify({ ip, metadata }),
        }),
    getStatus: () => fetchAPI('/ddos/status'),
    getAlerts: (limit?: number) => fetchAPI(`/ddos/alerts?limit=${limit || 10}`),
    simulate: (count?: number, ip?: string) =>
        fetchAPI('/ddos/simulate', {
            method: 'POST',
            body: JSON.stringify({ count, ip }),
        }),
    reset: () => fetchAPI('/ddos/reset', { method: 'POST' }),
};

// Merkle API
export const merkleAPI = {
    build: (data: string[]) =>
        fetchAPI('/merkle/build', {
            method: 'POST',
            body: JSON.stringify({ data }),
        }),
    addBlock: (data: string) =>
        fetchAPI<{ success: boolean; rootHash: string; visualization: any }>('/merkle/add', {
            method: 'POST',
            body: JSON.stringify({ data }),
        }),
    reset: () => fetchAPI<{ success: boolean; message: string }>('/merkle/reset', { method: 'POST' }),
    getLeaves: () => fetchAPI<{ leaves: any[] }>('/merkle/leaves'),
    getRootHash: () => fetchAPI('/merkle/root'),
    getProof: (index: number) => fetchAPI(`/merkle/proof/${index}`),
    verify: (data: string, proof: object) =>
        fetchAPI('/merkle/verify', {
            method: 'POST',
            body: JSON.stringify({ data, proof }),
        }),
    getVisualization: () => fetchAPI('/merkle/visualization'),
};

// Supply Chain API
export const supplyAPI = {
    getGraph: () => fetchAPI('/supply/graph'),
    injectVulnerability: (packageId: string, vulnerability?: string) =>
        fetchAPI('/supply/vulnerability', {
            method: 'POST',
            body: JSON.stringify({ packageId, vulnerability }),
        }),
    scan: () => fetchAPI('/supply/scan', { method: 'POST' }),
    reset: () => fetchAPI('/supply/reset', { method: 'POST' }),
};

export default {
    malware: malwareAPI,
    logs: logsAPI,
    ids: idsAPI,
    firewall: firewallAPI,
    ddos: ddosAPI,
    merkle: merkleAPI,
    supply: supplyAPI,
};
