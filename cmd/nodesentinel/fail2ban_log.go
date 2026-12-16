package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxFail2BanLogSize = 64 << 20

var fail2banActionPattern = regexp.MustCompile(`\b(?:Ban|Unban)\s+`)

func readFail2BanLog(ctx context.Context, path string, since, until int64) ([]map[string]any, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("Fail2Ban log path must be absolute")
	}
	events := []map[string]any{}
	for _, filePath := range []string{path + ".1", path} {
		file, err := os.Open(filePath)
		if errors.Is(err, os.ErrNotExist) && filePath != path {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("open Fail2Ban log: %w", err)
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return nil, fmt.Errorf("inspect Fail2Ban log: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > maxFail2BanLogSize {
			file.Close()
			return nil, errors.New("Fail2Ban log must be a regular file no larger than 64 MiB")
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 1<<20)
		for scanner.Scan() {
			if err := ctx.Err(); err != nil {
				file.Close()
				return nil, err
			}
			line := scanner.Text()
			if !fail2banActionPattern.MatchString(line) {
				continue
			}
			if len(line) < 23 {
				file.Close()
				return nil, errors.New("unsupported Fail2Ban log event format")
			}
			timestamp, err := time.ParseInLocation("2006-01-02 15:04:05,000", line[:23], time.Local)
			if err != nil {
				file.Close()
				return nil, errors.New("unsupported Fail2Ban log event format")
			}
			seconds := float64(timestamp.UnixMilli()) / 1000
			if seconds < float64(since) || seconds >= float64(until) {
				continue
			}
			if strings.Contains(line, "] Restore Ban ") {
				continue
			}
			if !fail2banNotificationPattern.MatchString(line) || !strings.Contains(line, "fail2ban") {
				file.Close()
				return nil, errors.New("unsupported Fail2Ban log event format")
			}
			events = append(events, map[string]any{"type": "fail2ban", "message": line, "timestamp": seconds})
		}
		scanErr := scanner.Err()
		closeErr := file.Close()
		if scanErr != nil {
			return nil, fmt.Errorf("read Fail2Ban log: %w", scanErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close Fail2Ban log: %w", closeErr)
		}
	}
	return events, nil
}
