package com.pptp2socks.app;

import java.util.ArrayDeque;
import java.util.Deque;

public final class LogStore {
    private static final int MAX_LINES = 250;
    private static final Deque<String> lines = new ArrayDeque<>(MAX_LINES);

    private LogStore() {}

    public static synchronized void append(String line) {
        if (lines.size() >= MAX_LINES) {
            lines.removeFirst();
        }
        lines.addLast(line);
    }

    public static synchronized void clear() {
        lines.clear();
    }

    public static synchronized String dump() {
        StringBuilder sb = new StringBuilder();
        for (String l : lines) {
            sb.append(l).append('\n');
        }
        return sb.toString();
    }
}
