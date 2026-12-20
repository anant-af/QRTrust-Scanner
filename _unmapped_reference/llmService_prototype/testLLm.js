const { analyzeQR } = require("./llmService");

const qrData = {
    qrType: "URL",

    claimedContext: "banking",

    payload: {
        url: "https://secure-login-example.com"
    },

    analysis: {
        redirects: [
            "https://short.example/abc",
            "https://secure-login-example.com/login"
        ],

        finalDomain: "secure-login-example.com",

        reputation: "unknown",

        findings: [
            "Multiple redirects detected",
            "Domain identity could not be verified",
            "Login page detected"
        ]
    },

    risk: {
        level: "HIGH",

        reasons: [
            "Unverified destination domain",
            "Login page detected",
            "Multiple redirects"
        ]
    }
};

async function main() {

    console.log("Sending QR Shield security data to Gemini...\n");

    try {

        const result = await analyzeQR(qrData);

        console.log("Gemini Response:\n");
        console.log(JSON.stringify(result, null, 2));

    } catch (error) {

        console.log("ERROR:");
        console.log(error);

    }
}

main();