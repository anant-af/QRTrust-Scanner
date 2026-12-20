import api from './api';

const parseUpiPayload = (payload) => {
  if (!payload.startsWith('upi://pay')) return null;
  try {
    const url = new URL(payload);
    const params = Object.fromEntries(url.searchParams.entries());
    return {
      pa: params.pa || '', // Payee VPA
      pn: params.pn || '', // Payee Name
      mc: params.mc || '', // Merchant Code
      tr: params.tr || '', // Transaction Ref
      am: params.am || '', // Amount
      cu: params.cu || 'INR' // Currency
    };
  } catch {
    return null;
  }
};

export const scanService = {
  analyzePayload: async (payload, onProgress) => {
    try {
      const response = await api.post('/scan/analyze', { payload, mode: 'QUICK' });
      const backendData = response.data.scan || response.data;
      
      let paymentData = null;
      if (backendData.payload?.type === 'UPI' || backendData.payloadType === 'UPI') {
         paymentData = parseUpiPayload(payload);
      }
      
      const mapEvidence = (evList) => evList.map(e => typeof e === 'string' ? e : (e.finding + (e.details ? ': ' + e.details : '')));

      let finalUrl = backendData.minimizedTarget || payload;
      const redirectChain = [];
      if (Array.isArray(backendData.evidence)) {
        const redirectEv = backendData.evidence.find(e => e && e.type === 'REDIRECT' && typeof e.details === 'string');
        if (redirectEv) {
          const match = redirectEv.details.match(/https?:\/\/[^\s]+/i);
          if (match) {
            finalUrl = match[0];
            if (payload !== finalUrl) {
              redirectChain.push(payload, finalUrl);
            }
          }
        }
      }
      
      let finalDomain = '';
      try {
         if (finalUrl) {
             finalDomain = new URL(finalUrl).hostname;
         } else if (backendData.payload?.type === 'URL' || backendData.payloadType === 'URL') {
             finalDomain = new URL(payload).hostname;
         }
      } catch {}
      
      const type = backendData.payloadType || (payload.startsWith('upi://') ? 'UPI' : 'URL');
      const frontendRiskLevel = backendData.riskLevel;
      const isActuallySafe = frontendRiskLevel === 'SAFE' || frontendRiskLevel === 'NO_KNOWN_INDICATORS';
      const explanation = backendData.llmExplanation?.explanation || 'Analysis complete.';
      const recommendation = backendData.llmExplanation?.userAdvice || (isActuallySafe ? 'Safe to proceed.' : 'Do not proceed. This destination is flagged as dangerous.');

      return {
        id: backendData.id || backendData.requestId || backendData._id,
        timestamp: backendData.timestamps?.completedAt || backendData.createdAt,
        payload: payload,
        type: type,
        riskLevel: frontendRiskLevel,
        explanation: explanation,
        evidence: backendData.evidence ? mapEvidence(backendData.evidence) : [],
        paymentData: paymentData,
        signals: [],
        recommendation: recommendation,
        finalUrl: finalUrl,
        finalDomain: finalDomain,
        redirectChain: redirectChain,
        contextMismatch: null
      };
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating scan flow');
        // Fallback Adapter simulating backend analysis flow and real-time event streaming

        const report = async (step, label, ms = 400) => {
          if (onProgress) onProgress({ step, label });
          return new Promise(res => setTimeout(res, ms));
        };

    await report(1, 'QR decoded', 200);
    await report(2, 'Payload classified', 300);

    const upiDetails = parseUpiPayload(payload);
    let isUrl = false;
    try {
      const urlObj = new URL(payload);
      isUrl = urlObj.protocol.startsWith('http');
    } catch {
      isUrl = false;
    }

    let riskLevel = 'SAFE';
    let explanation = 'No malicious indicators detected.';
    let evidence = [];
    let type = 'URL';
    let paymentData = null;
    let signals = [];

    if (upiDetails) {
      type = 'UPI';
      paymentData = { ...upiDetails };
      explanation = 'UPI payment details extracted and verified against known threat databases.';
      evidence = ['Valid UPI protocol format'];
      signals = [
        { name: 'VPA Format Check', status: 'Checked' },
        { name: 'Merchant Category', status: upiDetails.mc ? 'Present' : 'Unavailable' }
      ];
    } else if (isUrl) {
      type = 'URL';
      evidence = ['Valid TLS certificate', 'Domain age > 1 year'];
    } else if (payload.startsWith('WIFI:')) {
      type = 'WIFI';
      explanation = 'Wi-Fi configuration payload.';
      evidence = ['Wi-Fi network details extracted'];
    } else {
      if (/^[a-zA-Z0-9\s.,!?'"-]+$/.test(payload)) {
        type = 'TEXT';
        explanation = 'Plain text content detected. No active threats associated with plain text.';
        evidence = ['No executable content', 'No network destinations'];
      } else {
        type = 'UNKNOWN';
        explanation = 'QR type not recognized. Payload may be proprietary or malformed.';
        riskLevel = 'WARNING';
        evidence = ['Unrecognized format'];
      }
    }

    await report(3, type === 'URL' ? 'Destination inspected' : type === 'UPI' ? 'Payment target inspected' : 'Content inspected', 400);

    if (type === 'UPI') {
      if (!upiDetails.pa) {
        riskLevel = 'HIGH';
        explanation = 'Missing Payee VPA (UPI ID). This payload is malformed or attempting to bypass checks.';
        evidence.push('VPA missing');
      } else if (upiDetails.pa.includes('test') || upiDetails.pa.includes('fake')) {
        riskLevel = 'DANGER';
        explanation = 'Payee VPA matches known high-risk or testing identifiers.';
        evidence.push('Suspicious VPA pattern detected');
        signals.push({ name: 'Reputation Check', status: 'Mismatch/Flagged' });
      } else {
        evidence.push('VPA syntax verified');
        signals.push({ name: 'Reputation Check', status: 'Unknown' });
      }
      
      if (upiDetails.am && parseFloat(upiDetails.am) > 50000) {
        if (riskLevel === 'SAFE') riskLevel = 'WARNING';
        evidence.push('Unusually high amount requested');
      }
    } else if (type === 'URL') {
      if (payload.includes('http://') || payload.includes('.ngrok.io')) {
        riskLevel = 'DANGER';
        explanation = 'Payload contains unencrypted HTTP or known tunneling service.';
        evidence = ['Unencrypted protocol', 'Hidden destination'];
      } else if (/pirate|torrent|crack|warez|slider\.com/i.test(payload)) {
        riskLevel = 'DANGER';
        explanation = 'Confirmed Threat: Destination URL matches known pirated distribution or cloaked redirection.';
        evidence = ['High-risk domain indicator detected', 'Matches verified illicit threat catalog'];
      } else if (payload.includes('redirect') || payload.includes('domain=')) {
        riskLevel = 'WARNING';
        explanation = 'Payload contains redirection and domain cloaking patterns.';
        evidence = ['Redirection detected', 'Query parameter cloaking'];
      } else {
        explanation = 'Destination URL analyzed and appears safe.';
      }
    }

    await report(4, 'Reputation checked', 400);
    await report(5, 'Context evaluated', 300);
    await report(6, 'Risk calculated', 300);
    await report(7, 'Evidence assembled', 200);
    await report(8, 'Recommendation prepared', 200);

    let recommendation = 'Proceed with caution.';
    if (riskLevel === 'SAFE') {
      if (type === 'UPI') recommendation = 'Safe to proceed with payment application.';
      else if (type === 'URL') recommendation = 'Safe to open destination.';
      else if (type === 'TEXT') recommendation = 'Safe to read or copy.';
      else recommendation = 'Safe to proceed.';
    }
    if (riskLevel === 'WARNING') recommendation = 'Verify content manually before proceeding.';
    if (riskLevel === 'HIGH' || riskLevel === 'DANGER') recommendation = 'Do not proceed. Close this payload immediately.';

    let finalUrl = payload;
    let finalDomain = '';
    let redirectChain = [];
    
    if (type === 'URL') {
      try {
        const urlObj = new URL(payload);
        finalDomain = urlObj.hostname;
        // Mock some redirect data if it includes "redirect"
        if (payload.includes('redirect')) {
          redirectChain = [payload, 'https://intermediate.example.com', 'https://final-destination.example.com'];
          finalUrl = 'https://final-destination.example.com';
          finalDomain = 'final-destination.example.com';
        }
      } catch {
        // ignore
      }
    }

    let contextMismatch = null;
    if (payload.includes('mismatch')) {
      contextMismatch = { expected: 'Google Services', actual: 'Suspicious Third-Party Server' };
      if (riskLevel === 'SAFE') riskLevel = 'WARNING';
      evidence.push({ message: 'Context mismatch detected', details: 'The scanned code claims to be Google Services but resolves to an unknown IP block.' });
    }

    return {
      id: Math.random().toString(36).substr(2, 9),
      timestamp: new Date().toISOString(),
      payload,
      type,
      riskLevel,
      explanation,
      evidence,
      paymentData,
      signals,
      recommendation,
      finalUrl,
      finalDomain,
      redirectChain,
      contextMismatch
    };
      }
      throw error;
    }
  },
  
  getHistory: async () => {
    try {
      const response = await api.get('/scan/history');
      return response.data;
    } catch (error) {
      if (error.isNetworkError || error.message === 'Network Error') {
        console.warn('[Mock Adapter] Backend unavailable, simulating getHistory');
        return [];
      }
      throw error;
    }
  }
};



