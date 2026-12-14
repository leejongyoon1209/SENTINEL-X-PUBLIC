package io.sentinelx.nexushr.auth.telemetry.v2.http;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.Charset;

final class CountingHttpServletResponse extends HttpServletResponseWrapper {
    private ServletOutputStream output;
    private PrintWriter writer;
    private long bytes;
    CountingHttpServletResponse(HttpServletResponse response) { super(response); }
    long writtenBytes() {
        if (writer != null) writer.flush();
        return bytes;
    }
    @Override public ServletOutputStream getOutputStream() throws IOException {
        if (writer != null) throw new IllegalStateException("getWriter() has already been called");
        if (output == null) output = new CountingOutputStream(super.getOutputStream());
        return output;
    }
    @Override public PrintWriter getWriter() throws IOException {
        if (output != null) throw new IllegalStateException("getOutputStream() has already been called");
        if (writer == null) {
            output = new CountingOutputStream(super.getOutputStream());
            String encoding = getCharacterEncoding();
            writer = new PrintWriter(new OutputStreamWriter(output,
                    Charset.forName(encoding == null ? "ISO-8859-1" : encoding)), false);
        }
        return writer;
    }
    private final class CountingOutputStream extends ServletOutputStream {
        private final ServletOutputStream delegate;
        private CountingOutputStream(ServletOutputStream delegate) { this.delegate = delegate; }
        @Override public void write(int value) throws IOException { delegate.write(value); bytes++; }
        @Override public void write(byte[] buffer, int offset, int length) throws IOException {
            delegate.write(buffer, offset, length); bytes += length;
        }
        @Override public void flush() throws IOException { delegate.flush(); }
        @Override public void close() throws IOException { delegate.close(); }
        @Override public boolean isReady() { return delegate.isReady(); }
        @Override public void setWriteListener(WriteListener listener) { delegate.setWriteListener(listener); }
    }
}
