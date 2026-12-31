// Package utility 读写持久化的 YAML 配置。
package utility

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v4"
)

// MaxConfigBytes 限制完整 YAML 文档的大小。
const MaxConfigBytes = 1 << 20

// ErrDurability 表示文件已替换，但目录同步失败。
var ErrDurability = errors.New("配置已应用，目录同步失败")

// ErrTooLarge 表示配置文件超过大小限制。
var ErrTooLarge = errors.New("配置文件过大")

// ReadYAML 在默认值上解码单份文档，保留未指定的字段并拒绝未知字段。
func ReadYAML[T any](path string, defaults T) (T, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, MaxConfigBytes+1))
	if err != nil {
		return defaults, err
	}
	if len(raw) > MaxConfigBytes {
		return defaults, fmt.Errorf("%q: %w", path, ErrTooLarge)
	}
	value := &defaults
	if err := yaml.Load(raw, &value, yaml.WithKnownFields()); err != nil {
		return defaults, fmt.Errorf("读取 %q: %w", path, err)
	}
	if value == nil {
		return defaults, fmt.Errorf("%q 缺少配置对象", path)
	}
	return *value, nil
}

// WriteYAML 按实际编码后的字节数限制大小，保证写入的配置可重新读取。
func WriteYAML(path string, value any) (committed bool, err error) {
	raw, err := yaml.Dump(value, yaml.WithLineWidth(-1))
	if err != nil {
		return false, err
	}
	if len(raw) > MaxConfigBytes {
		return false, ErrTooLarge
	}
	return replace(path, raw)
}

// replace 将数据写入同目录的临时文件，落盘后原子替换并同步目录。
func replace(path string, data []byte) (committed bool, err error) {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return false, err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	temp, err := os.CreateTemp(parent, ".xtun-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(data)
	if err == nil {
		err = temp.Sync()
	}
	if err = errors.Join(err, temp.Close()); err != nil {
		return false, err
	}
	if err = os.Rename(temp.Name(), path); err != nil {
		return false, err
	}
	if err = dir.Sync(); err != nil {
		return true, fmt.Errorf("%w: %w", ErrDurability, err)
	}
	return true, nil
}
