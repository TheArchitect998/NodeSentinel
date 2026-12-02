package main

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

const (
	backupRetention      = 7
	maxBackupEntrySize   = int64(20 << 30)
	backupManifestFile   = "manifest.json"
	backupSettingsFile   = "settings.json"
	backupMetricsFile    = "metrics.sqlite3"
	backupMonitoringFile = "monitoring.sqlite3"
	pendingRestoreFile   = "restore-pending.json"
)

var backupIDPattern = regexp.MustCompile(`^nodesentinel-[0-9]{8}-[0-9]{6}\.[0-9]{9}\.zip$`)

type backupManifest struct {
	FormatVersion int      `json:"format_version"`
	CreatedAt     string   `json:"created_at"`
	Files         []string `json:"files"`
}

type backupInfo struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
	SizeBytes int64  `json:"size_bytes"`
}

func backupDirectory(stateDir string) string {
	return filepath.Join(stateDir, "backups")
}

func backupPath(stateDir, id string) (string, error) {
	if !backupIDPattern.MatchString(id) || filepath.Base(id) != id {
		return "", errors.New("invalid backup ID")
	}
	return filepath.Join(backupDirectory(stateDir), id), nil
}

func (d *dashboard) createBackup(ctx context.Context) (backupInfo, error) {
	dir := backupDirectory(d.store.stateDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return backupInfo{}, fmt.Errorf("create backup directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return backupInfo{}, fmt.Errorf("protect backup directory: %w", err)
	}
	workDir, err := os.MkdirTemp(dir, ".snapshot-")
	if err != nil {
		return backupInfo{}, fmt.Errorf("create backup workspace: %w", err)
	}
	defer os.RemoveAll(workDir)

	for _, source := range []struct {
		db   *sql.DB
		name string
	}{{d.store.db, backupMetricsFile}, {d.store.monitorDB, backupMonitoringFile}} {
		if err := ctx.Err(); err != nil {
			return backupInfo{}, err
		}
		snapshot := filepath.Join(workDir, source.name)
		if _, err := source.db.ExecContext(ctx, `VACUUM INTO ?`, snapshot); err != nil {
			return backupInfo{}, fmt.Errorf("snapshot %s: %w", source.name, err)
		}
		if err := os.Chmod(snapshot, 0600); err != nil {
			return backupInfo{}, fmt.Errorf("protect %s snapshot: %w", source.name, err)
		}
	}
	d.store.mu.Lock()
	settings, err := d.store.readSettings()
	d.store.mu.Unlock()
	if err != nil {
		return backupInfo{}, fmt.Errorf("read settings for backup: %w", err)
	}
	settingsBytes, err := json.Marshal(settings)
	if err != nil {
		return backupInfo{}, fmt.Errorf("encode settings for backup: %w", err)
	}
	settingsPath := filepath.Join(workDir, backupSettingsFile)
	if err := os.WriteFile(settingsPath, settingsBytes, 0600); err != nil {
		return backupInfo{}, fmt.Errorf("write settings snapshot: %w", err)
	}

	created := time.Now().UTC()
	id := "nodesentinel-" + created.Format("20060102-150405.000000000") + ".zip"
	finalPath, err := backupPath(d.store.stateDir, id)
	if err != nil {
		return backupInfo{}, err
	}
	archive, err := os.CreateTemp(dir, ".backup-*.tmp")
	if err != nil {
		return backupInfo{}, fmt.Errorf("create backup archive: %w", err)
	}
	tempPath := archive.Name()
	defer os.Remove(tempPath)
	if err := archive.Chmod(0600); err != nil {
		archive.Close()
		return backupInfo{}, fmt.Errorf("protect backup archive: %w", err)
	}
	zipWriter := zip.NewWriter(archive)
	manifest := backupManifest{
		FormatVersion: 1, CreatedAt: created.Format(time.RFC3339Nano),
		Files: []string{backupSettingsFile, backupMetricsFile, backupMonitoringFile},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err == nil {
		err = writeBackupEntry(zipWriter, backupManifestFile, manifestBytes)
	}
	for _, name := range manifest.Files {
		if err != nil {
			break
		}
		file, openErr := os.Open(filepath.Join(workDir, name))
		if openErr != nil {
			err = openErr
			break
		}
		info, statErr := file.Stat()
		if statErr != nil {
			file.Close()
			err = statErr
			break
		}
		header := &zip.FileHeader{Name: name, Method: zip.Deflate, UncompressedSize64: uint64(info.Size())}
		header.SetMode(0600)
		entry, createErr := zipWriter.CreateHeader(header)
		if createErr == nil {
			_, createErr = io.Copy(entry, file)
		}
		closeErr := file.Close()
		if createErr != nil {
			err = createErr
		} else if closeErr != nil {
			err = closeErr
		}
	}
	if err != nil {
		zipWriter.Close()
		archive.Close()
		return backupInfo{}, fmt.Errorf("write backup archive: %w", err)
	}
	if err := zipWriter.Close(); err != nil {
		archive.Close()
		return backupInfo{}, fmt.Errorf("finish backup archive: %w", err)
	}
	if err := archive.Sync(); err != nil {
		archive.Close()
		return backupInfo{}, fmt.Errorf("sync backup archive: %w", err)
	}
	if err := archive.Close(); err != nil {
		return backupInfo{}, fmt.Errorf("close backup archive: %w", err)
	}
	if err := os.Rename(tempPath, finalPath); err != nil {
		return backupInfo{}, fmt.Errorf("publish backup archive: %w", err)
	}
	info, err := os.Stat(finalPath)
	if err != nil {
		return backupInfo{}, fmt.Errorf("inspect backup archive: %w", err)
	}
	if err := pruneBackups(dir); err != nil {
		return backupInfo{}, err
	}
	return backupInfo{ID: id, CreatedAt: created.Format(time.RFC3339), SizeBytes: info.Size()}, nil
}

func writeBackupEntry(writer *zip.Writer, name string, data []byte) error {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(0600)
	entry, err := writer.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = entry.Write(data)
	return err
}

func pruneBackups(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list backups for retention: %w", err)
	}
	pendingID := ""
	marker, err := os.ReadFile(filepath.Join(filepath.Dir(dir), pendingRestoreFile))
	if err == nil {
		var pending struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(marker, &pending); err != nil || !backupIDPattern.MatchString(pending.ID) {
			return errors.New("pending restore request is invalid; refusing to prune backups")
		}
		pendingID = pending.ID
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read pending restore request for retention: %w", err)
	}
	type fileInfo struct {
		name string
		path string
		time time.Time
	}
	files := []fileInfo{}
	for _, entry := range entries {
		if entry.IsDir() || !backupIDPattern.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect backup %s: %w", entry.Name(), err)
		}
		files = append(files, fileInfo{name: entry.Name(), path: filepath.Join(dir, entry.Name()), time: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].time.After(files[j].time) })
	kept := 0
	for _, file := range files {
		if file.name == pendingID {
			continue
		}
		if kept < backupRetention {
			kept++
			continue
		}
		old := file
		if err := os.Remove(old.path); err != nil {
			return fmt.Errorf("remove expired backup: %w", err)
		}
	}
	return nil
}

func (d *dashboard) listBackups(w http.ResponseWriter, _ *http.Request) {
	dir := backupDirectory(d.store.stateDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, map[string]any{"backups": []backupInfo{}})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot list backups")
		return
	}
	backups := []backupInfo{}
	for _, entry := range entries {
		if entry.IsDir() || !backupIDPattern.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Cannot inspect backup")
			return
		}
		backups = append(backups, backupInfo{
			ID: entry.Name(), CreatedAt: info.ModTime().UTC().Format(time.RFC3339), SizeBytes: info.Size(),
		})
	}
	sort.Slice(backups, func(i, j int) bool { return backups[i].CreatedAt > backups[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"backups": backups})
}

func (d *dashboard) createBackupHandler(w http.ResponseWriter, r *http.Request) {
	info, err := d.createBackup(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot create backup: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (d *dashboard) downloadBackup(w http.ResponseWriter, r *http.Request) {
	path, err := backupPath(d.store.stateDir, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid backup ID")
		return
	}
	if _, err := os.Stat(path); err != nil {
		writeError(w, http.StatusNotFound, "Backup not found")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	http.ServeFile(w, r, path)
}

func (d *dashboard) scheduleBackupRestore(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID string `json:"id"`
	}
	if !decodeBody(w, r, &input) {
		return
	}
	path, err := backupPath(d.store.stateDir, input.ID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid backup ID")
		return
	}
	if err := validateBackupArchive(d.store.stateDir, path); err != nil {
		writeError(w, http.StatusBadRequest, "Backup cannot be restored: "+err.Error())
		return
	}
	if _, err := os.Stat(filepath.Join(d.store.stateDir, pendingRestoreFile)); err == nil {
		writeError(w, http.StatusConflict, "A backup restore is already scheduled")
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, "Cannot check pending restore request")
		return
	}
	data, err := json.Marshal(map[string]string{"id": input.ID})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot schedule restore")
		return
	}
	if err := writePrivateFileAtomic(d.store.stateDir, pendingRestoreFile, data); err != nil {
		writeError(w, http.StatusInternalServerError, "Cannot schedule restore")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "restart_required": true})
}

func (d *dashboard) backupLoop(ctx context.Context) {
	if _, err := d.createBackup(ctx); err != nil && ctx.Err() == nil {
		log.Printf("Automatic backup failed: %v", err)
	}
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := d.createBackup(ctx); err != nil && ctx.Err() == nil {
				log.Printf("Automatic backup failed: %v", err)
			}
		}
	}
}

func validateBackupArchive(stateDir, path string) error {
	tempDir, err := os.MkdirTemp(stateDir, ".restore-check-")
	if err != nil {
		return fmt.Errorf("create validation workspace: %w", err)
	}
	defer os.RemoveAll(tempDir)
	_, err = extractBackup(path, tempDir)
	return err
}

func backupEntryName(name string) (string, bool) {
	switch name {
	case backupManifestFile:
		return backupManifestFile, true
	case backupSettingsFile:
		return backupSettingsFile, true
	case backupMetricsFile:
		return backupMetricsFile, true
	case backupMonitoringFile:
		return backupMonitoringFile, true
	default:
		return "", false
	}
}

func extractBackup(path, destination string) (backupManifest, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return backupManifest{}, fmt.Errorf("open archive: %w", err)
	}
	defer reader.Close()
	found := map[string]bool{}
	var manifest backupManifest
	for _, file := range reader.File {
		name, ok := backupEntryName(file.Name)
		if file.FileInfo().IsDir() || !ok || found[name] {
			return backupManifest{}, errors.New("archive contains unexpected or duplicate files")
		}
		if file.UncompressedSize64 > uint64(maxBackupEntrySize) {
			return backupManifest{}, errors.New("archive entry exceeds the size limit")
		}
		if (name == backupManifestFile && file.UncompressedSize64 > 1<<20) ||
			(name == backupSettingsFile && file.UncompressedSize64 > 16<<20) {
			return backupManifest{}, errors.New("archive metadata exceeds the size limit")
		}
		found[name] = true
		source, err := file.Open()
		if err != nil {
			return backupManifest{}, fmt.Errorf("read archive entry: %w", err)
		}
		targetPath := filepath.Join(destination, name)
		target, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			source.Close()
			return backupManifest{}, fmt.Errorf("create restored file: %w", err)
		}
		written, copyErr := io.Copy(target, io.LimitReader(source, maxBackupEntrySize+1))
		sourceErr, targetErr := source.Close(), target.Close()
		if copyErr != nil || sourceErr != nil || targetErr != nil || written != int64(file.UncompressedSize64) ||
			written > maxBackupEntrySize {
			return backupManifest{}, errors.New("archive entry is truncated or invalid")
		}
		if name == backupManifestFile {
			data, err := os.ReadFile(targetPath)
			if err != nil {
				return backupManifest{}, err
			}
			if err := json.Unmarshal(data, &manifest); err != nil {
				return backupManifest{}, errors.New("archive manifest is invalid")
			}
		}
	}
	if !found[backupManifestFile] || !found[backupSettingsFile] ||
		!found[backupMetricsFile] || !found[backupMonitoringFile] {
		return backupManifest{}, errors.New("archive is missing required state files")
	}
	if manifest.FormatVersion != 1 || len(manifest.Files) != 3 ||
		manifest.Files[0] != backupSettingsFile || manifest.Files[1] != backupMetricsFile ||
		manifest.Files[2] != backupMonitoringFile {
		return backupManifest{}, errors.New("unsupported backup manifest")
	}
	settingsData, err := os.ReadFile(filepath.Join(destination, backupSettingsFile))
	if err != nil {
		return backupManifest{}, fmt.Errorf("read backup settings: %w", err)
	}
	settings := map[string]any{}
	if err := json.Unmarshal(settingsData, &settings); err != nil {
		return backupManifest{}, errors.New("backup settings are invalid")
	}
	for _, name := range []string{backupMetricsFile, backupMonitoringFile} {
		if err := checkSQLiteFile(filepath.Join(destination, name)); err != nil {
			return backupManifest{}, fmt.Errorf("backup database %s is invalid: %w", name, err)
		}
	}
	return manifest, nil
}

func checkSQLiteFile(path string) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("integrity check returned %q", result)
	}
	return nil
}

func writePrivateFileAtomic(directory, name string, contents []byte) error {
	file, err := os.CreateTemp(directory, ".pending-")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, filepath.Join(directory, name))
}

func applyPendingBackupRestore(stateDir string) error {
	markerPath := filepath.Join(stateDir, pendingRestoreFile)
	data, err := os.ReadFile(markerPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pending restore request: %w", err)
	}
	var marker struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		return errors.New("pending restore request is invalid")
	}
	path, err := backupPath(stateDir, marker.ID)
	if err != nil {
		return err
	}
	tempDir, err := os.MkdirTemp(stateDir, ".restore-")
	if err != nil {
		return fmt.Errorf("create restore workspace: %w", err)
	}
	defer os.RemoveAll(tempDir)
	if _, err := extractBackup(path, tempDir); err != nil {
		return fmt.Errorf("validate pending backup: %w", err)
	}
	for _, name := range []string{backupMetricsFile, backupMonitoringFile, backupSettingsFile} {
		if name == backupMetricsFile || name == backupMonitoringFile {
			if err := os.Remove(filepath.Join(stateDir, name+"-wal")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove old database journal: %w", err)
			}
			if err := os.Remove(filepath.Join(stateDir, name+"-shm")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove old database journal: %w", err)
			}
		}
		if err := replaceStateFile(filepath.Join(tempDir, name), filepath.Join(stateDir, name)); err != nil {
			return err
		}
	}
	if err := os.Remove(markerPath); err != nil {
		return fmt.Errorf("clear pending restore request: %w", err)
	}
	return nil
}

func replaceStateFile(source, target string) error {
	previous := target + ".restore-old"
	if err := os.Remove(previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale state file: %w", err)
	}
	_, statErr := os.Stat(target)
	hadTarget := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("inspect existing state file: %w", statErr)
	}
	if hadTarget {
		if err := os.Rename(target, previous); err != nil {
			return fmt.Errorf("stage existing state file: %w", err)
		}
	}
	if err := os.Rename(source, target); err != nil {
		if hadTarget {
			if restoreErr := os.Rename(previous, target); restoreErr != nil {
				return fmt.Errorf("replace state file: %w; rollback failed: %v", err, restoreErr)
			}
		}
		return fmt.Errorf("replace state file: %w", err)
	}
	if hadTarget {
		if err := os.Remove(previous); err != nil {
			return fmt.Errorf("remove previous state file: %w", err)
		}
	}
	return nil
}
