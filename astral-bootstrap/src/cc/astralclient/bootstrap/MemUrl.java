package cc.astralclient.bootstrap;

import java.io.ByteArrayInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.net.URLStreamHandlerFactory;

final class MemUrl extends URLStreamHandler {
    static void bind() {
        try {
            URL.setURLStreamHandlerFactory(new F());
        } catch (Error ignored) {
        }
    }

    @Override
    protected URLConnection openConnection(URL u) {
        return new A(u);
    }

    static final class F implements URLStreamHandlerFactory {
        @Override
        public URLStreamHandler createURLStreamHandler(String protocol) {
            return MemFs.S.equalsIgnoreCase(protocol) ? new MemUrl() : null;
        }
    }

    static final class A extends URLConnection {
        private byte[] data;

        A(URL url) {
            super(url);
        }

        private String key() {
            String p = url.getPath();
            if (p == null) return "";
            p = MemFs.norm(p);
            if (p.equals("/") || p.equals(MemFs.R)) return "";
            if (p.startsWith(MemFs.R + "/")) return p.substring(MemFs.R.length() + 1);
            if (p.startsWith("/")) return p.substring(1);
            return p;
        }

        @Override
        public void connect() throws IOException {
            if (connected) return;
            data = AstralGuardNative.rd(key());
            if (data == null) {
                throw new FileNotFoundException(url.toString());
            }
            connected = true;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            connect();
            return new ByteArrayInputStream(data);
        }

        @Override
        public long getContentLengthLong() {
            try {
                connect();
                return data != null ? data.length : -1L;
            } catch (IOException e) {
                return -1L;
            }
        }
    }
}
