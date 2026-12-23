
const express = require("express");

const app = express();
const PORT = process.env.PORT || 3000;
const API_KEY = process.env.API_KEY;

app.use(express.json({ limit: "10kb" }));

// Daftar platform yang dikenali
const platforms = {
  linkvertise: ["linkvertise.com", "linkvertise.net"],
  lootlabs: ["lootlabs.gg"],
  workink: ["work.ink"],
  adlinkfly: ["adlinkfly.com"]
};

// Memeriksa domain
function detectPlatform(host) {
  for (const [name, domains] of Object.entries(platforms)) {
    if (domains.some(domain =>
      host === domain || host.endsWith("." + domain)
    )) {
      return name;
    }
  }

  return "other";
}

// Keamanan API Key
function authenticate(req, res, next) {
  if (!API_KEY) {
    return res.status(503).json({
      success: false,
      message: "API_KEY belum dikonfigurasi."
    });
  }

  const key = req.headers.authorization;

  if (key !== `Bearer ${API_KEY}`) {
    return res.status(401).json({
      success: false,
      message: "API Key tidak valid."
    });
  }

  next();
}

// Halaman utama
app.get("/", (req, res) => {
  res.json({
    name: "Nafis URL Inspector API",
    status: "online",
    version: "1.0.0"
  });
});

// Pemeriksaan URL
app.post("/api/inspect", authenticate, (req, res) => {
  try {
    const { url } = req.body;

    if (!url || typeof url !== "string") {
      return res.status(400).json({
        success: false,
        message: "Masukkan URL yang valid."
      });
    }

    const parsed = new URL(url);

    if (!["http:", "https:"].includes(parsed.protocol)) {
      return res.status(400).json({
        success: false,
        message: "Protokol URL tidak didukung."
      });
    }

    if (parsed.username || parsed.password) {
      return res.status(400).json({
        success: false,
        message: "URL dengan kredensial tidak diizinkan."
      });
    }

    const host = parsed.hostname.toLowerCase();

    if (
      host === "localhost" ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      /^[\d.]+$/.test(host) ||
      host.includes(":")
    ) {
      return res.status(400).json({
        success: false,
        message: "Alamat tujuan tidak diizinkan."
      });
    }

    const platform = detectPlatform(host);

    res.json({
      success: true,
      service: "Nafis URL Inspector",
      original_url: parsed.href,
      domain: host,
      protocol: parsed.protocol.replace(":", ""),
      platform: platform,
      recognized: platform !== "other",
      redirect_check: "not_performed",
      official_api: "requires_authorization",
      timestamp: new Date().toISOString()
    });

  } catch (error) {
    res.status(400).json({
      success: false,
      message: "Format URL tidak valid."
    });
  }
});

// Menjalankan server
app.listen(PORT, () => {
  console.log(`Nafis URL Inspector berjalan di port ${PORT}`);
});
