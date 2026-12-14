# Encryption Scanner: zero npm dependencies, so the image is just Node plus the source.
FROM docker.io/library/node:22-alpine

# Extra fonts for PDF reports with non-Latin names (Indic scripts, Thai, Chinese, Japanese, Korean).
# Only TrueType-outline fonts can be embedded, hence WenQuanYi Zen Hei rather than the CFF-based Noto CJK.
# The bundled DejaVu fonts already cover Latin, Greek and Cyrillic.
#   docker build --build-arg EXTRA_FONTS=true -t encryption-scanner .
ARG EXTRA_FONTS=false
RUN if [ "$EXTRA_FONTS" = "true" ]; then \
      apk add --no-cache font-noto font-noto-arabic font-noto-hebrew font-noto-devanagari \
        font-noto-bengali font-noto-tamil font-noto-gujarati font-noto-thai font-wqy-zenhei; \
    fi

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8088 \
    DATA_DIR=/data \
    NPM_CONFIG_UPDATE_NOTIFIER=false

WORKDIR /app
COPY package.json LICENSE ./
COPY src ./src
COPY public ./public
COPY fonts ./fonts
COPY test ./test

# Scans and configuration live in /data: mount a volume there to keep them.
RUN mkdir -p /data && chown node:node /data
VOLUME /data
USER node

EXPOSE 8088
# Any HTTP answer (including 401 when basic auth is on) means the server is up.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/').then(r=>process.exit(r.status<500?0:1),()=>process.exit(1))"

CMD ["node", "src/server.js"]
