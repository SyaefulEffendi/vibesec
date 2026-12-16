#!/bin/sh
set -e

echo "[VibeSec Server] Menjalankan migrasi database Prisma..."
npx prisma migrate deploy

echo "[VibeSec Server] Menjalankan seeder awal (idempoten)..."
node prisma/seed.js

echo "[VibeSec Server] Menyalakan Express + Socket.io Server..."
exec node src/server.js
