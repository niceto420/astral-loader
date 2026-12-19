package cc.astralclient.bootstrap.protocol.astralmem;

import cc.astralclient.bootstrap.AstralGuardNative;

import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;

public final class Handler extends URLStreamHandler {
    @Override
    protected URLConnection openConnection(URL u) {
        return new MemUrlConnection(u);
    }

    private static final class MemUrlConnection extends URLConnection {
        private final String key;
        private byte[] cached;

        MemUrlConnection(URL url) {
            super(url);
            String p = url.getPath();
            if (p == null) p = "";
            if (p.startsWith("/mod/")) {
                p = p.substring(5);
            } else if (p.equals("/mod")) {
                p = "";
            } else if (p.startsWith("/")) {
                p = p.substring(1);
            }
            while (p.endsWith("/")) {
                p = p.substring(0, p.length() - 1);
            }
            this.key = p;
        }

        @Override
        public void connect() throws IOException {
            if (connected) return;
            if (!AstralGuardNative.exists(key)) {
                throw new FileNotFoundException("In-memory entry not found: " + key);
            }
            connected = true;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            connect();
            if (cached == null) {
                cached = AstralGuardNative.readEntry(key);
            }
            if (cached == null) {
                throw new FileNotFoundException("In-memory file not found: " + key);
            }
            return new ByteArrayInputStream(cached);
        }

        @Override
        public long getContentLengthLong() {
            long sz = AstralGuardNative.getSize(key);
            return sz >= 0 ? sz : -1L;
        }
    }
}
