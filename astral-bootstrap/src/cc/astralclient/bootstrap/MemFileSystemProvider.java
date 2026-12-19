package cc.astralclient.bootstrap;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.NonWritableChannelException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.nio.file.spi.FileSystemProvider;
import java.util.*;

public final class MemFileSystemProvider extends FileSystemProvider {
    public static final String SCHEME = "astralmem";
    public static final String MOD_ROOT = "/mod";

    private final MemFileSystem fs = new MemFileSystem(this);

    @Override
    public String getScheme() {
        return SCHEME;
    }

    @Override
    public FileSystem newFileSystem(URI uri, Map<String, ?> env) {
        return fs;
    }

    @Override
    public FileSystem getFileSystem(URI uri) {
        return fs;
    }

    @Override
    public Path getPath(URI uri) {
        if (!SCHEME.equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Unsupported scheme: " + uri.getScheme());
        }
        String rawPath = uri.getPath();
        if (rawPath == null || rawPath.isEmpty()) {
            rawPath = MOD_ROOT;
        }
        return new MemPath(fs, normalizePath(rawPath));
    }

    static String normalizePath(String raw) {
        String s = raw.replace('\\', '/');
        String[] parts = s.split("/");
        Deque<String> stack = new ArrayDeque<>();
        for (String p : parts) {
            if (p.isEmpty() || ".".equals(p)) continue;
            if ("..".equals(p)) {
                if (!stack.isEmpty()) stack.removeLast();
            } else {
                stack.addLast(p);
            }
        }
        if (stack.isEmpty()) return "/";
        StringBuilder sb = new StringBuilder();
        for (String p : stack) {
            sb.append('/').append(p);
        }
        return sb.toString();
    }

    static String toStoreKey(Path path) {
        String abs = path.toAbsolutePath().normalize().toString();
        if (abs.equals("/") || abs.equals(MOD_ROOT)) {
            return "";
        }
        if (abs.startsWith(MOD_ROOT + "/")) {
            return abs.substring(MOD_ROOT.length() + 1);
        }
        if (abs.startsWith("/")) {
            return abs.substring(1);
        }
        return abs;
    }

    @Override
    public InputStream newInputStream(Path path, OpenOption... options) throws IOException {
        String key = toStoreKey(path);
        byte[] data = AstralGuardNative.readEntry(key);
        if (data == null) {
            throw new NoSuchFileException(path.toString());
        }
        return new ByteArrayInputStream(data);
    }

    @Override
    public SeekableByteChannel newByteChannel(Path path, Set<? extends OpenOption> options, FileAttribute<?>... attrs) throws IOException {
        if (options != null && (options.contains(StandardOpenOption.WRITE)
                || options.contains(StandardOpenOption.APPEND)
                || options.contains(StandardOpenOption.CREATE)
                || options.contains(StandardOpenOption.CREATE_NEW))) {
            throw new AccessDeniedException(path.toString());
        }
        String key = toStoreKey(path);
        byte[] data = AstralGuardNative.readEntry(key);
        if (data == null) {
            throw new NoSuchFileException(path.toString());
        }
        return new ReadOnlyByteArrayChannel(data);
    }

    @Override
    public DirectoryStream<Path> newDirectoryStream(Path dir, DirectoryStream.Filter<? super Path> filter) throws IOException {
        String key = toStoreKey(dir);
        if (!AstralGuardNative.isDirectory(key)) {
            throw new NotDirectoryException(dir.toString());
        }
        String[] children = AstralGuardNative.listDir(key);
        List<Path> list = new ArrayList<>();
        if (children != null) {
            for (String child : children) {
                Path p = dir.resolve(child);
                if (filter == null || filter.accept(p)) {
                    list.add(p);
                }
            }
        }
        return new DirectoryStream<>() {
            @Override
            public Iterator<Path> iterator() {
                return list.iterator();
            }

            @Override
            public void close() {}
        };
    }

    @Override
    public void createDirectory(Path dir, FileAttribute<?>... attrs) throws IOException {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public void delete(Path path) throws IOException {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public void copy(Path source, Path target, CopyOption... options) throws IOException {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public void move(Path source, Path target, CopyOption... options) throws IOException {
        throw new ReadOnlyFileSystemException();
    }

    @Override
    public boolean isSameFile(Path path, Path path2) {
        return Objects.equals(path.toAbsolutePath().normalize(), path2.toAbsolutePath().normalize());
    }

    @Override
    public boolean isHidden(Path path) {
        return false;
    }

    @Override
    public FileStore getFileStore(Path path) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void checkAccess(Path path, AccessMode... modes) throws IOException {
        String key = toStoreKey(path);
        if (!AstralGuardNative.exists(key)) {
            throw new NoSuchFileException(path.toString());
        }
        for (AccessMode mode : modes) {
            if (mode == AccessMode.WRITE) {
                throw new AccessDeniedException(path.toString());
            }
        }
    }

    @Override
    public <V extends FileAttributeView> V getFileAttributeView(Path path, Class<V> type, LinkOption... options) {
        if (type == BasicFileAttributeView.class) {
            @SuppressWarnings("unchecked")
            V view = (V) new BasicFileAttributeView() {
                @Override
                public String name() {
                    return "basic";
                }

                @Override
                public BasicFileAttributes readAttributes() throws IOException {
                    return MemFileSystemProvider.this.readAttributes(path, BasicFileAttributes.class, options);
                }

                @Override
                public void setTimes(FileTime lastModifiedTime, FileTime lastAccessTime, FileTime createTime) {
                    throw new ReadOnlyFileSystemException();
                }
            };
            return view;
        }
        return null;
    }

    @Override
    public <A extends BasicFileAttributes> A readAttributes(Path path, Class<A> type, LinkOption... options) throws IOException {
        if (type != BasicFileAttributes.class) {
            throw new UnsupportedOperationException("Unsupported attribute type: " + type);
        }
        String key = toStoreKey(path);
        boolean isDir = AstralGuardNative.isDirectory(key);
        if (!isDir && !AstralGuardNative.exists(key)) {
            throw new NoSuchFileException(path.toString());
        }
        long size = isDir ? 0L : Math.max(0L, AstralGuardNative.getSize(key));
        @SuppressWarnings("unchecked")
        A attrs = (A) new MemBasicAttributes(isDir, size, key);
        return attrs;
    }

    @Override
    public Map<String, Object> readAttributes(Path path, String attributes, LinkOption... options) throws IOException {
        BasicFileAttributes a = readAttributes(path, BasicFileAttributes.class, options);
        Map<String, Object> map = new HashMap<>();
        map.put("isDirectory", a.isDirectory());
        map.put("isRegularFile", a.isRegularFile());
        map.put("isSymbolicLink", false);
        map.put("isOther", false);
        map.put("size", a.size());
        map.put("lastModifiedTime", a.lastModifiedTime());
        map.put("lastAccessTime", a.lastAccessTime());
        map.put("creationTime", a.creationTime());
        map.put("fileKey", a.fileKey());
        return map;
    }

    @Override
    public void setAttribute(Path path, String attribute, Object value, LinkOption... options) {
        throw new ReadOnlyFileSystemException();
    }

    private static final class MemBasicAttributes implements BasicFileAttributes {
        private static final FileTime EPOCH = FileTime.fromMillis(0L);
        private final boolean dir;
        private final long size;
        private final String key;

        MemBasicAttributes(boolean dir, long size, String key) {
            this.dir = dir;
            this.size = size;
            this.key = key;
        }

        @Override public FileTime lastModifiedTime() { return EPOCH; }
        @Override public FileTime lastAccessTime() { return EPOCH; }
        @Override public FileTime creationTime() { return EPOCH; }
        @Override public boolean isRegularFile() { return !dir; }
        @Override public boolean isDirectory() { return dir; }
        @Override public boolean isSymbolicLink() { return false; }
        @Override public boolean isOther() { return false; }
        @Override public long size() { return size; }
        @Override public Object fileKey() { return key; }
    }

    private static final class ReadOnlyByteArrayChannel implements SeekableByteChannel {
        private final byte[] data;
        private int pos = 0;
        private boolean open = true;

        ReadOnlyByteArrayChannel(byte[] data) {
            this.data = data;
        }

        @Override
        public int read(ByteBuffer dst) {
            if (pos >= data.length) return -1;
            int n = Math.min(dst.remaining(), data.length - pos);
            dst.put(data, pos, n);
            pos += n;
            return n;
        }

        @Override
        public int write(ByteBuffer src) {
            throw new NonWritableChannelException();
        }

        @Override
        public long position() {
            return pos;
        }

        @Override
        public SeekableByteChannel position(long newPosition) {
            this.pos = (int) Math.max(0, Math.min(newPosition, data.length));
            return this;
        }

        @Override
        public long size() {
            return data.length;
        }

        @Override
        public SeekableByteChannel truncate(long size) {
            throw new NonWritableChannelException();
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
        }
    }

    static final class MemFileSystem extends FileSystem {
        private final MemFileSystemProvider provider;

        MemFileSystem(MemFileSystemProvider provider) {
            this.provider = provider;
        }

        @Override public FileSystemProvider provider() { return provider; }
        @Override public void close() {}
        @Override public boolean isOpen() { return true; }
        @Override public boolean isReadOnly() { return true; }
        @Override public String getSeparator() { return "/"; }
        @Override public Iterable<Path> getRootDirectories() { return List.of(new MemPath(this, "/")); }
        @Override public Iterable<FileStore> getFileStores() { return List.of(); }
        @Override public Set<String> supportedFileAttributeViews() { return Set.of("basic"); }

        @Override
        public Path getPath(String first, String... more) {
            StringBuilder sb = new StringBuilder(first);
            for (String m : more) {
                if (!m.isEmpty()) {
                    if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '/') sb.append('/');
                    sb.append(m);
                }
            }
            return new MemPath(this, sb.toString());
        }

        @Override
        public PathMatcher getPathMatcher(String syntaxAndPattern) {
            throw new UnsupportedOperationException();
        }

        @Override
        public UserPrincipalLookupService getUserPrincipalLookupService() {
            throw new UnsupportedOperationException();
        }

        @Override
        public WatchService newWatchService() {
            throw new UnsupportedOperationException();
        }
    }

    static final class MemPath implements Path {
        private final MemFileSystem fs;
        private final String path;
        private final boolean absolute;
        private final String[] segments;

        MemPath(MemFileSystem fs, String raw) {
            this.fs = fs;
            String s = raw.replace('\\', '/');
            this.absolute = s.startsWith("/");
            if (absolute) {
                while (s.length() > 1 && s.endsWith("/")) {
                    s = s.substring(0, s.length() - 1);
                }
            } else {
                while (s.endsWith("/")) {
                    s = s.substring(0, s.length() - 1);
                }
            }
            this.path = s;
            if (s.isEmpty() || "/".equals(s)) {
                this.segments = new String[0];
            } else {
                String trimmed = absolute ? s.substring(1) : s;
                List<String> list = new ArrayList<>();
                for (String seg : trimmed.split("/")) {
                    if (!seg.isEmpty()) list.add(seg);
                }
                this.segments = list.toArray(new String[0]);
            }
        }

        @Override public FileSystem getFileSystem() { return fs; }
        @Override public boolean isAbsolute() { return absolute; }
        @Override public Path getRoot() { return absolute ? new MemPath(fs, "/") : null; }

        @Override
        public Path getFileName() {
            if (segments.length == 0) return null;
            return new MemPath(fs, segments[segments.length - 1]);
        }

        @Override
        public Path getParent() {
            if (segments.length == 0) return null;
            if (segments.length == 1) return absolute ? new MemPath(fs, "/") : null;
            StringBuilder sb = new StringBuilder(absolute ? "/" : "");
            for (int i = 0; i < segments.length - 1; i++) {
                if (i > 0) sb.append('/');
                sb.append(segments[i]);
            }
            return new MemPath(fs, sb.toString());
        }

        @Override public int getNameCount() { return segments.length; }

        @Override
        public Path getName(int index) {
            return new MemPath(fs, segments[index]);
        }

        @Override
        public Path subpath(int beginIndex, int endIndex) {
            StringBuilder sb = new StringBuilder();
            for (int i = beginIndex; i < endIndex; i++) {
                if (i > beginIndex) sb.append('/');
                sb.append(segments[i]);
            }
            return new MemPath(fs, sb.toString());
        }

        @Override
        public boolean startsWith(Path other) {
            if (!(other instanceof MemPath o)) return false;
            if (this.absolute != o.absolute || o.segments.length > this.segments.length) return false;
            for (int i = 0; i < o.segments.length; i++) {
                if (!this.segments[i].equals(o.segments[i])) return false;
            }
            return true;
        }

        @Override
        public boolean endsWith(Path other) {
            if (!(other instanceof MemPath o)) return false;
            if (o.absolute) return this.equals(o);
            if (o.segments.length > this.segments.length) return false;
            int offset = this.segments.length - o.segments.length;
            for (int i = 0; i < o.segments.length; i++) {
                if (!this.segments[offset + i].equals(o.segments[i])) return false;
            }
            return true;
        }

        @Override
        public Path normalize() {
            if (absolute) {
                return new MemPath(fs, normalizePath(path));
            }
            Deque<String> stack = new ArrayDeque<>();
            for (String seg : segments) {
                if (".".equals(seg)) continue;
                if ("..".equals(seg)) {
                    if (!stack.isEmpty() && !"..".equals(stack.peekLast())) {
                        stack.removeLast();
                    } else {
                        stack.addLast("..");
                    }
                } else {
                    stack.addLast(seg);
                }
            }
            return new MemPath(fs, String.join("/", stack));
        }

        @Override
        public Path resolve(Path other) {
            if (other.isAbsolute()) return other;
            String otherStr = other.toString();
            if (otherStr.isEmpty()) return this;
            if ("/".equals(path)) return new MemPath(fs, "/" + otherStr);
            if (path.isEmpty()) return new MemPath(fs, otherStr);
            return new MemPath(fs, path + "/" + otherStr);
        }

        @Override
        public Path relativize(Path other) {
            if (!(other instanceof MemPath o) || this.absolute != o.absolute) {
                throw new IllegalArgumentException("Cannot relativize " + other + " against " + this);
            }
            MemPath a = (MemPath) this.normalize();
            MemPath b = (MemPath) o.normalize();
            int common = 0;
            while (common < a.segments.length && common < b.segments.length
                    && a.segments[common].equals(b.segments[common])) {
                common++;
            }
            List<String> rel = new ArrayList<>();
            for (int i = common; i < a.segments.length; i++) {
                rel.add("..");
            }
            for (int i = common; i < b.segments.length; i++) {
                rel.add(b.segments[i]);
            }
            return new MemPath(fs, String.join("/", rel));
        }

        @Override
        public URI toUri() {
            MemPath abs = (MemPath) toAbsolutePath().normalize();
            String key = toStoreKey(abs);
            boolean isDir = AstralGuardNative.isDirectory(key);
            String uriPath = abs.path;
            if (isDir && !uriPath.endsWith("/")) {
                uriPath = uriPath + "/";
            }
            try {
                return new URI(SCHEME, null, uriPath, null);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public Path toAbsolutePath() {
            if (absolute) return this;
            return new MemPath(fs, MOD_ROOT + (path.isEmpty() ? "" : "/" + path));
        }

        @Override
        public Path toRealPath(LinkOption... options) {
            return toAbsolutePath().normalize();
        }

        @Override
        public File toFile() {
            throw new UnsupportedOperationException("In-memory path has no disk File");
        }

        @Override
        public WatchKey register(WatchService watcher, WatchEvent.Kind<?>[] events, WatchEvent.Modifier... modifiers) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int compareTo(Path other) {
            return this.toString().compareTo(other.toString());
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof MemPath that)) return false;
            return Objects.equals(this.path, that.path);
        }

        @Override
        public int hashCode() {
            return Objects.hash(path);
        }

        @Override
        public String toString() {
            return path;
        }
    }
}
