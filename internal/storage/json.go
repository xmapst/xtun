// Package storage 读写持久化的 JSON 状态。
package storage

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// MaxJSONBytes 是单份配置文件和 API 请求体的大小上限。
const MaxJSONBytes = 256 << 10

// ErrDurability 表示文件已替换，但目录同步失败。
var ErrDurability = errors.New("配置已应用，目录同步失败")

// ReadJSON 读取一份有大小限制的 JSON，对未知字段和多余内容报错。
func ReadJSON(path string, value any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, MaxJSONBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxJSONBytes {
		return errors.New("配置文件过大")
	}
	return DecodeJSON(bytes.NewReader(raw), value)
}

// DecodeJSON 用于文件和限制过大小的管理接口请求体。
func DecodeJSON(body io.Reader, value any) error {
	return json.UnmarshalRead(body, value, json.RejectUnknownMembers(true))
}

// Replace 将数据写入同目录的临时文件，落盘后原子替换并同步目录。
func Replace(path string, data []byte) (committed bool, err error) {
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
