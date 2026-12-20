require("dotenv").config();

const { GoogleGenAI } = require("@google/genai");

const ai = new GoogleGenAI({
    apiKey: process.env.GEMINI_API_KEY
});

async function main() {
    const response = await ai.interactions.create({
        model: "gemini-3.8-flash",
        input: "Explain QR code security in one simple sentence."
    });

    console.log(response.output_text);
}

main();