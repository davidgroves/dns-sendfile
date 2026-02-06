package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// Level matches plan: data, debug, info, warn, critical
type Level int

const (
	LevelData Level = iota
	LevelDebug
	LevelInfo
	LevelWarn
	LevelCritical
)

var (
	defaultLogger *slog.Logger
	currentLevel  Level
)

func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(s) {
	case "data":
		return LevelData, nil
	case "debug":
		return LevelDebug, nil
	case "info":
		return LevelInfo, nil
	case "warn":
		return LevelWarn, nil
	case "critical":
		return LevelCritical, nil
	default:
		return LevelInfo, fmt.Errorf("unknown level %q (use: data, debug, info, warn, critical)", s)
	}
}

func Init(level Level, w io.Writer) {
	currentLevel = level
	if w == nil {
		w = os.Stdout
	}
	defaultLogger = slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func enabled(l Level) bool {
	return l >= currentLevel
}

func Data(msg string, args ...any) {
	if enabled(LevelData) {
		defaultLogger.Debug("[data] "+msg, argsToSlog(args)...)
	}
}

func Debug(msg string, args ...any) {
	if enabled(LevelDebug) {
		defaultLogger.Debug(msg, argsToSlog(args)...)
	}
}

func Info(msg string, args ...any) {
	if enabled(LevelInfo) {
		defaultLogger.Info(msg, argsToSlog(args)...)
	}
}

func Warn(msg string, args ...any) {
	if enabled(LevelWarn) {
		defaultLogger.Warn(msg, argsToSlog(args)...)
	}
}

func Critical(msg string, args ...any) {
	if enabled(LevelCritical) {
		defaultLogger.Error(msg, argsToSlog(args)...)
	}
}

// Dataf, Debugf, Infof, Warnf, Criticalf log with fmt.Sprintf interpolation.
func Dataf(format string, a ...any) {
	if enabled(LevelData) {
		defaultLogger.Debug("[data] " + fmt.Sprintf(format, a...))
	}
}

func Debugf(format string, a ...any) {
	if enabled(LevelDebug) {
		defaultLogger.Debug(fmt.Sprintf(format, a...))
	}
}

func Infof(format string, a ...any) {
	if enabled(LevelInfo) {
		defaultLogger.Info(fmt.Sprintf(format, a...))
	}
}

func Warnf(format string, a ...any) {
	if enabled(LevelWarn) {
		defaultLogger.Warn(fmt.Sprintf(format, a...))
	}
}

func Criticalf(format string, a ...any) {
	if enabled(LevelCritical) {
		defaultLogger.Error(fmt.Sprintf(format, a...))
	}
}

func argsToSlog(args []any) []any {
	if len(args)%2 != 0 {
		return append([]any{"msg", fmt.Sprint(args[len(args)-1])}, args[:len(args)-1]...)
	}
	return args
}
