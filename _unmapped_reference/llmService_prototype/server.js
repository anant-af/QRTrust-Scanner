const express = require("express");
const { analyzeQR } = require("./llmService");

const app = express();

app.use(express.json());

app.post("/api/analyze", async (req, res) => {

    try {

        const qrData = req.body;

        // Basic validation
        if (!qrData || Object.keys(qrData).length === 0) {
            return res.status(400).json({
                error: "QR security data is required"
            });
        }

        if (!qrData.qrType) {
            return res.status(400).json({
                error: "qrType is required"
            });
        }

        if (!qrData.analysis) {
            return res.status(400).json({
                error: "analysis data is required"
            });
        }

        if (!qrData.risk) {
            return res.status(400).json({
                error: "risk data is required"
            });
        }

        // Send validated data to LLM
        const result = await analyzeQR(qrData);

        res.status(200).json(result);

    } catch (error) {

        console.error("LLM Error:", error);

        res.status(500).json({
            error: "LLM analysis failed"
        });
    }
});

const PORT = 3000;

app.listen(PORT, () => {
    console.log(`QR Shield LLM server running on http://localhost:${PORT}`);
});