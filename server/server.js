import express from "express";
import multer from "multer";
import Joi from "joi";
import Ajv from "ajv";
import addFormats from "ajv-formats";
import { fileTypeFromFile } from "file-type";

import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import net from "node:net";

const app = express();
const PORT = 3000;

const STORAGE = "/app/storage";
const TEMP = path.join(os.tmpdir(), "uploads");

await fs.mkdir(STORAGE, { recursive: true });
await fs.mkdir(TEMP, { recursive: true });

// Joi: Metadaten validieren
const metadataSchema = Joi.object({
  title: Joi.string().trim().min(1).max(100).required(),
  description: Joi.string().max(500).allow("").required()
}).unknown(false);

// Ajv: JSON-Schema laden
const ajv = new Ajv({
  allErrors: true,
  strict: false
});

addFormats(ajv);

const jsonSchema = JSON.parse(
  await fs.readFile("/app/schema.json", "utf8")
);

const validateDataset = ajv.compile(jsonSchema);

// Multer: Uploads temporär speichern
const upload = multer({
  dest: TEMP,
  limits: {
    fileSize: 10 * 1024 * 1024,
    files: 5
  }
});

const allowedTypes = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "application/pdf": "pdf"
};

// ClamAV: TCP INSTREAM
function scanWithClamAV(filePath) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({
      host: "clamav",
      port: 3310
    });

    let response = "";
    let finished = false;

    const timer = setTimeout(() => {
      fail(new Error("ClamAV Zeitüberschreitung"));
    }, 60000);

    function fail(error) {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      socket.destroy();
      reject(error);
    }

    socket.on("error", fail);

    socket.on("data", data => {
      response += data.toString();

      if (response.includes("\0")) {
        if (finished) return;

        finished = true;
        clearTimeout(timer);
        socket.destroy();

        if (response.includes("FOUND")) {
          reject(new Error("Virus erkannt"));
        } else if (response.includes("OK")) {
          resolve(true);
        } else {
          reject(new Error("ClamAV Scan fehlgeschlagen"));
        }
      }
    });

    socket.on("connect", async () => {
      try {
        socket.write("zINSTREAM\0");

        const stream = await fs.open(filePath, "r");
        const buffer = Buffer.alloc(64 * 1024);

        try {
          let position = 0;

          while (true) {
            const { bytesRead } = await stream.read(
              buffer, 0, buffer.length, position
            );

            if (bytesRead === 0) break;

            position += bytesRead;

            const chunk = buffer.subarray(0, bytesRead);
            const length = Buffer.alloc(4);
            length.writeUInt32BE(bytesRead);

            if (!socket.write(Buffer.concat([length, chunk]))) {
              await new Promise(resolve =>
                socket.once("drain", resolve)
              );
            }
          }
        } finally {
          await stream.close();
        }

        socket.end(Buffer.alloc(4));

      } catch (error) {
        fail(error);
      }
    });
  });
}

// Upload-Endpunkt
app.post("/upload", (req, res) => {
  upload.array("files", 5)(req, res, async uploadError => {
    const uploaded = req.files || [];
    let recordDir = null;
    let persisted = false;

    try {
      if (uploadError) {
        throw new Error("Upload-Fehler: " + uploadError.message);
      }

      let metadata;

      try {
        metadata = JSON.parse(req.body.metadata);
      } catch {
        throw new Error("Metadaten sind kein gültiges JSON");
      }

      const { error } = metadataSchema.validate(metadata);

      if (error) {
        throw new Error("Joi-Validierung: " + error.message);
      }

      if (uploaded.length === 0) {
        throw new Error("Keine Datei hochgeladen");
      }

      // Dateiformat anhand der Magic Bytes prüfen
      const fileInformation = [];

      for (const file of uploaded) {
        const detected = await fileTypeFromFile(file.path);

        if (!detected || !allowedTypes[detected.mime]) {
          throw new Error("Ungültiges Dateiformat");
        }

        const extension = path.extname(file.originalname).toLowerCase();

        const validExtension =
          detected.mime === "image/jpeg"
            ? [".jpg", ".jpeg"].includes(extension)
            : extension === "." + allowedTypes[detected.mime];

        if (!validExtension) {
          throw new Error("Dateiendung stimmt nicht mit Dateiinhalt überein");
        }

        fileInformation.push({
          file,
          mimeType: detected.mime
        });
      }

      // ClamAV: Dateien scannen
      for (const item of fileInformation) {
        await scanWithClamAV(item.file.path);
      }

      // JSON-Datensatz erstellen
      const id = crypto.randomUUID();

      const dataset = {
        id,
        createdAt: new Date().toISOString(),
        metadata,
        files: fileInformation.map(item => ({
          filename: path.basename(item.file.originalname),
          mimeType: item.mimeType,
          storageFilename:
            crypto.randomUUID() + "." + allowedTypes[item.mimeType]
        }))
      };

      // Ajv: Datensatz validieren
      if (!validateDataset(dataset)) {
        throw new Error(
          "Ajv-Validierung: " +
          JSON.stringify(validateDataset.errors)
        );
      }

      // Dateien dauerhaft speichern
      recordDir = path.join(STORAGE, id);
      await fs.mkdir(recordDir);

      for (let i = 0; i < fileInformation.length; i++) {
        const destination = path.join(
          recordDir,
          dataset.files[i].storageFilename
        );

        await fs.copyFile(
          fileInformation[i].file.path,
          destination
        );
      }

      // JSON-Datensatz speichern
      await fs.writeFile(
        path.join(recordDir, "record.json"),
        JSON.stringify(dataset, null, 2),
        { flag: "wx" }
      );

      persisted = true;

      res.status(201).json({
        success: true,
        message: "Dateien erfolgreich geprüft und gespeichert",
        id,
        dataset
      });

    } catch (error) {
      console.error("Upload fehlgeschlagen:", error.message);

      if (recordDir && !persisted) {
        await fs.rm(recordDir, {
          recursive: true,
          force: true
        }).catch(console.error);
      }

      res.status(400).json({
        success: false,
        message: error.message
      });

    } finally {
      await Promise.all(
        uploaded.map(file =>
          fs.rm(file.path, { force: true })
        )
      );
    }
  });
});

// Client bereitstellen
app.use(express.static("/app/public"));

// Server starten
app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server läuft auf Port ${PORT}`);
});