
# Node.js als Grundlage
FROM node:22-alpine

# Arbeitsverzeichnis erstellen
WORKDIR /app

# package.json kopieren
COPY package.json ./

# Abhängigkeiten installieren
RUN npm install --omit=dev

# Projektdateien kopieren
COPY server.js ./
COPY schema.json ./
COPY public ./public

# Speicherordner erstellen
RUN mkdir -p /app/storage

# Port freigeben
EXPOSE 3000

# Server starten
CMD ["npm", "start"]
