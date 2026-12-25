package service

import (
    "context"
    "encoding/json"
    "errors"
    "net"
    "net/http"
    "os"
    "path/filepath"
    "strings"
    "time"

    "gorm.io/gorm"
)

type localP2PIdentityResponse struct {
    UserID     uint   `json:"user_id"`
    DeviceID   string `json:"device_id"`
    DeviceUUID string `json:"device_uuid"`
}

// Separate private adapter. Never mount this handler on the public API router.
// The caller must already be within the explicitly authorized local IPC
// boundary. An identity response does not authorize a remote session or
// establish ownership of a proposed endpoint.
func localP2PIdentityHandler(db *gorm.DB, key []byte) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Cache-Control","no-store")
        if r.URL.Path!="/identity" || r.Method!=http.MethodPost {
            w.WriteHeader(http.StatusNotFound)
            return
        }
        // No remote forwarding or request body is supported.
        if r.ContentLength!=0 {
            w.WriteHeader(http.StatusBadRequest)
            return
        }
        h:=r.Header.Get("Authorization")
        if !strings.HasPrefix(h,"Bearer ") {
            w.WriteHeader(http.StatusUnauthorized)
            return
        }
        identity,err:=ResolveP2PDeviceIdentity(r.Context(),db,key,strings.TrimPrefix(h,"Bearer "),time.Now())
        if err!=nil {
            w.WriteHeader(http.StatusUnauthorized)
            return
        }
        w.Header().Set("Content-Type","application/json")
        _=json.NewEncoder(w).Encode(localP2PIdentityResponse{
            UserID:identity.UserID, DeviceID:identity.DeviceID, DeviceUUID:identity.DeviceUUID,
        })
    })
}

type LocalP2PIdentityServer struct {
    listener *net.UnixListener
    server *http.Server
}

// Start a local-only socket in an existing private directory owned and managed
// by the service operator. The socket is never exposed over TCP, and the method
// is not invoked by the default management API startup. An existing socket,
// symlink, file, or non-private directory is refused instead of replaced.
func NewLocalP2PIdentityServer(path string,db *gorm.DB,key []byte)(*LocalP2PIdentityServer,error){
    if db==nil || !filepath.IsAbs(path) {return nil,errors.New("private absolute socket path required")}
    dir:=filepath.Dir(path)
    resolved,err:=filepath.EvalSymlinks(dir)
    if err!=nil || resolved!=dir {return nil,errors.New("private socket directory required")}
    info,err:=os.Stat(dir)
    if err!=nil || !info.IsDir() || info.Mode().Perm()&0077!=0{
        return nil,errors.New("private socket directory required")
    }
    if _,err:=os.Lstat(path);!os.IsNotExist(err){return nil,errors.New("socket path must not exist")}
    listener,err:=net.ListenUnix("unix",&net.UnixAddr{Name:path,Net:"unix"})
    if err!=nil{return nil,err}
    if err:=os.Chmod(path,0600);err!=nil{listener.Close();return nil,err}
    listener.SetUnlinkOnClose(true)
    keyCopy:=append([]byte(nil),key...)
    return &LocalP2PIdentityServer{listener:listener,server:&http.Server{
        Handler:localP2PIdentityHandler(db,keyCopy),
        ReadHeaderTimeout:3*time.Second, ReadTimeout:5*time.Second,
        WriteTimeout:5*time.Second, IdleTimeout:5*time.Second,MaxHeaderBytes:8192,
    }},nil
}

func (s *LocalP2PIdentityServer) Serve() error{
    err:=s.server.Serve(s.listener)
    if errors.Is(err,http.ErrServerClosed){return nil}
    return err
}

func (s *LocalP2PIdentityServer) Shutdown(ctx context.Context)error{
    return s.server.Shutdown(ctx)
}
