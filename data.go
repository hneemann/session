package session

import (
	"errors"
	"fmt"
	"github.com/hneemann/session/fileSys"
	"golang.org/x/crypto/bcrypt"
	"time"
	"unicode"
)

type FilePersist[D any] interface {
	// Load is called to load existing data
	Load(f fileSys.FileSystem) (*D, error)
	// Init is called to initiate newly created data
	Init(f fileSys.FileSystem, d *D) error
	// Save is called to save the data
	Save(f fileSys.FileSystem, d *D) error
}

func NewFileManager[D any](fsf FileSystemFactory, fp FilePersist[D]) *FileManager[D] {
	return &FileManager[D]{filePersist: fp, fileSystemFactory: fsf}
}

type FileManager[D any] struct {
	filePersist       FilePersist[D]
	fileSystemFactory FileSystemFactory
	crypt             bool
}

var _ Manager[int] = &FileManager[int]{}

func (fm *FileManager[D]) EnableEncryption() *FileManager[D] {
	fm.crypt = true
	return fm
}

func (fm *FileManager[D]) DoesUserExist(user string) bool {
	return fm.fileSystemFactory.DoesUserExist(user)
}

func (fm *FileManager[D]) CreateUser(user string, pass string) (*D, error) {
	for _, r := range user {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_') {
			return nil, errors.New("username not valid")
		}
	}

	userFS, err := fm.fileSystemFactory.Create(user, true)
	if err == nil {
		bcryptPass, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("could not generate bcrypt hash for user %s: %w", user, err)
		}
		err = fileSys.WriteFile(userFS, "id", bcryptPass)
		if err != nil {
			return nil, fmt.Errorf("could not write id file for user %s: %w", user, err)
		}
		var items D
		return &items, nil
	}
	return nil, errors.New("user already exists")
}

func (fm *FileManager[D]) CheckPassword(user string, pass string) bool {
	userFS, err := fm.fileSystemFactory.Create(user, false)
	if err != nil {
		return false
	}
	b, err := fileSys.ReadFile(userFS, "id")
	if err != nil {
		return false
	}
	err = bcrypt.CompareHashAndPassword(b, []byte(pass))
	if err != nil {
		return false
	}
	return true
}

func (fm *FileManager[D]) ChangePassword(user string, oldPass, newPass string) error {
	userFS, err := fm.fileSystemFactory.Create(user, false)
	if err != nil {
		return fmt.Errorf("could not create persistance for user %s: %w", user, err)
	}
	b, err := fileSys.ReadFile(userFS, "id")
	if err != nil {
		return fmt.Errorf("could not read id file for user %s: %w", user, err)
	}
	err = bcrypt.CompareHashAndPassword(b, []byte(oldPass))
	if err != nil {
		return fmt.Errorf("could not compare hash and password for user %s: %w", user, err)
	}

	bcryptPass, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("could not generate bcrypt hash for user %s: %w", user, err)
	}

	if fm.crypt {
		// re-encrypt key with new password
		cf, err := fileSys.NewCryptFileSystem(userFS, oldPass)
		if err != nil {
			return fmt.Errorf("could not create crypt file system for user %s: %w", user, err)
		}
		err = cf.ChangePassword(newPass)
		if err != nil {
			return fmt.Errorf("could not change password for user %s: %w", user, err)
		}
	}

	return fileSys.WriteFile(userFS, "id", bcryptPass)
}

func (fm *FileManager[D]) DeleteOldUsers(maxAge time.Duration) error {
	err := fm.fileSystemFactory.DeleteOldUsers(maxAge)
	if err != nil {
		return fmt.Errorf("could not delete old users: %w", err)
	}
	return nil
}

type persist[D any] struct {
	user string
	fm   *FileManager[D]
	fs   fileSys.FileSystem
}

func (p *persist[D]) Load() (*D, error) {
	return p.fm.filePersist.Load(p.fs)
}

func (p *persist[D]) Save(d *D) error {
	return p.fm.filePersist.Save(p.fs, d)
}

func (p *persist[D]) Init(d *D) error {
	return p.fm.filePersist.Init(p.fs, d)
}

func (p *persist[D]) CreateRecoveryKey() (string, error) {
	if cf, ok := p.fs.(*fileSys.CryptoFileSystem); ok {
		return cf.CreateRecoveryKey()
	}
	return "", errors.New("encryption not enabled")
}

func (fm *FileManager[D]) CreatePersist(user, pass string) (Persist[D], error) {
	f, err := fm.fileSystemFactory.Create(user, false)
	if err != nil {
		return nil, fmt.Errorf("could not create persistance for user %s: %w", user, err)
	}
	if fm.crypt {
		f, err = fileSys.NewCryptFileSystem(f, pass)
		if err != nil {
			return nil, fmt.Errorf("could not create crypt file system for user %s: %w", user, err)
		}
	}
	return &persist[D]{user: user, fm: fm, fs: f}, nil
}
