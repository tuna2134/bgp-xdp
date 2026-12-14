package control

import (
	"context"
	"log/slog"

	gobgplog "github.com/osrg/gobgp/v3/pkg/log"
)

// bgpLogger adapts GoBGP's logger interface onto slog.
type bgpLogger struct {
	log   *slog.Logger
	level slog.Level
}

func newBGPLogger(l *slog.Logger) gobgplog.Logger {
	return &bgpLogger{log: l.With("component", "gobgp"), level: slog.LevelInfo}
}

func (b *bgpLogger) emit(level slog.Level, msg string, fields gobgplog.Fields) {
	if level < b.level {
		return
	}
	attrs := make([]any, 0, len(fields)*2)
	for k, v := range fields {
		attrs = append(attrs, k, v)
	}
	b.log.Log(context.Background(), level, msg, attrs...)
}

func (b *bgpLogger) Panic(msg string, fields gobgplog.Fields) { b.emit(slog.LevelError, msg, fields) }
func (b *bgpLogger) Fatal(msg string, fields gobgplog.Fields) { b.emit(slog.LevelError, msg, fields) }
func (b *bgpLogger) Error(msg string, fields gobgplog.Fields) { b.emit(slog.LevelError, msg, fields) }
func (b *bgpLogger) Warn(msg string, fields gobgplog.Fields)  { b.emit(slog.LevelWarn, msg, fields) }
func (b *bgpLogger) Info(msg string, fields gobgplog.Fields)  { b.emit(slog.LevelInfo, msg, fields) }
func (b *bgpLogger) Debug(msg string, fields gobgplog.Fields) { b.emit(slog.LevelDebug, msg, fields) }

func (b *bgpLogger) SetLevel(level gobgplog.LogLevel) {
	switch level {
	case gobgplog.PanicLevel, gobgplog.FatalLevel, gobgplog.ErrorLevel:
		b.level = slog.LevelError
	case gobgplog.WarnLevel:
		b.level = slog.LevelWarn
	case gobgplog.InfoLevel:
		b.level = slog.LevelInfo
	default:
		b.level = slog.LevelDebug
	}
}

func (b *bgpLogger) GetLevel() gobgplog.LogLevel {
	switch b.level {
	case slog.LevelError:
		return gobgplog.ErrorLevel
	case slog.LevelWarn:
		return gobgplog.WarnLevel
	case slog.LevelInfo:
		return gobgplog.InfoLevel
	default:
		return gobgplog.DebugLevel
	}
}
