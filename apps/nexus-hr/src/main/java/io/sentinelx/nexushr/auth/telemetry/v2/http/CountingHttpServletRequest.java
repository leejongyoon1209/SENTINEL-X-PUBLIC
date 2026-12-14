package io.sentinelx.nexushr.auth.telemetry.v2.http;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;

final class CountingHttpServletRequest extends HttpServletRequestWrapper {
    private CountingHttpServletResponse response;
    private ServletInputStream input;
    private BufferedReader reader;
    private long bytes;
    private boolean eof;
    private boolean readerUsed;
    CountingHttpServletRequest(HttpServletRequest request) { super(request); }
    void response(CountingHttpServletResponse value) { response = value; }
    long consumedBytes() { return bytes; }
    boolean measurementComplete() { return eof; }

    @Override public ServletInputStream getInputStream() throws IOException {
        if (readerUsed) throw new IllegalStateException("getReader() has already been called");
        if (input == null) input = new CountingInputStream(super.getInputStream());
        return input;
    }
    @Override public BufferedReader getReader() throws IOException {
        if (input != null && !readerUsed) throw new IllegalStateException("getInputStream() has already been called");
        if (reader == null) {
            readerUsed = true;
            input = new CountingInputStream(super.getInputStream());
            String encoding = getCharacterEncoding();
            reader = new BufferedReader(new InputStreamReader(input,
                    Charset.forName(encoding == null ? "ISO-8859-1" : encoding)));
        }
        return reader;
    }
    @Override public AsyncContext startAsync() {
        if (response == null) return super.startAsync();
        return super.startAsync(this, response);
    }
    @Override public AsyncContext startAsync(ServletRequest request, ServletResponse response) {
        return super.startAsync(request, response);
    }

    private final class CountingInputStream extends ServletInputStream {
        private final ServletInputStream delegate;
        private CountingInputStream(ServletInputStream delegate) { this.delegate = delegate; }
        @Override public int read() throws IOException {
            int value = delegate.read();
            if (value < 0) eof = true; else bytes++;
            return value;
        }
        @Override public int read(byte[] buffer, int offset, int length) throws IOException {
            int count = delegate.read(buffer, offset, length);
            if (count < 0) eof = true; else bytes += count;
            return count;
        }
        @Override public boolean isFinished() { return delegate.isFinished(); }
        @Override public boolean isReady() { return delegate.isReady(); }
        @Override public void setReadListener(ReadListener listener) { delegate.setReadListener(listener); }
    }
}
