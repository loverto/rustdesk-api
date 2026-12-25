package service

import (
    "context"
    "encoding/json"
    "net"
    "net/http"
    "net/http/httptest"
    "os"
    "path/filepath"
    "strings"
    "testing"
    "time"
)

func TestP2PIdentitySocketLocalOnlyRoundTrip(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    dir,err:=filepath.EvalSymlinks(dir)
    if err!=nil{t.Fatal(err)}
    path:=filepath.Join(dir,"identity.sock")
    s,err:=NewLocalP2PIdentityServer(path,f.db,f.key)
    if err!=nil {t.Fatal(err)}
    done:=make(chan error,1)
    go func(){done<-s.Serve()}()
    t.Cleanup(func(){
        ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
        defer cancel()
        if err:=s.Shutdown(ctx);err!=nil {t.Error(err)}
        if err:=<-done;err!=nil {t.Error(err)}
    })
    info,err:=os.Stat(path)
    if err!=nil || info.Mode().Perm()!=0600 || info.Mode()&os.ModeSocket==0 {t.Fatal("socket not restricted")}
    transport:=&http.Transport{
        DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){
            return (&net.Dialer{}).DialContext(ctx,"unix",path)
        },
    }
    defer transport.CloseIdleConnections()
    client:=&http.Client{Transport:transport,Timeout:3*time.Second}
    req,err:=http.NewRequest(http.MethodPost,"http://local-private/identity",nil)
    if err!=nil {t.Fatal(err)}
    req.Header.Set("Authorization","Bearer "+f.token)
    res,err:=client.Do(req)
    if err!=nil {t.Fatal(err)}
    defer res.Body.Close()
    var out localP2PIdentityResponse
    if res.StatusCode!=http.StatusOK || json.NewDecoder(res.Body).Decode(&out)!=nil || out.UserID!=f.user || out.DeviceID!="synthetic-device" {t.Fatal("authenticated local identity not resolved")}
}

func TestP2PIdentitySocketUnapprovedInputDenied(t *testing.T){
    f:=newP2PIdentityFixture(t)
    h:=localP2PIdentityHandler(f.db,f.key)
    for _,tt:=range []struct{method,path,token,body string; status int}{
        {http.MethodGet,"/identity",f.token,"",http.StatusNotFound},
        {http.MethodPost,"/unknown",f.token,"",http.StatusNotFound},
        {http.MethodPost,"/identity","","",http.StatusUnauthorized},
        {http.MethodPost,"/identity","synthetic-invalid","",http.StatusUnauthorized},
        {http.MethodPost,"/identity",f.token,"{}",http.StatusBadRequest},
    }{
        r:=httptest.NewRequest(tt.method,tt.path,strings.NewReader(tt.body))
        if tt.token!="" {r.Header.Set("Authorization","Bearer "+tt.token)}
        w:=httptest.NewRecorder()
        h.ServeHTTP(w,r)
        if w.Code!=tt.status {t.Fatalf("unexpected response status: %d",w.Code)}
    }
}

func TestP2PIdentitySocketExistingPathPreserved(t *testing.T){
    f:=newP2PIdentityFixture(t)
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
    path:=filepath.Join(dir,"identity.sock")
    if err:=os.WriteFile(path,[]byte("synthetic existing file"),0600);err!=nil{t.Fatal(err)}
    if _,err:=NewLocalP2PIdentityServer(path,f.db,f.key);err==nil{t.Fatal("existing file replaced")}
    value,err:=os.ReadFile(path)
    if err!=nil || string(value)!="synthetic existing file"{t.Fatal("existing file changed")}
}

func TestP2PIdentitySocketNonPrivateDirectoryDenied(t *testing.T){
    f:=newP2PIdentityFixture(t)
    dir:=t.TempDir()
    if err:=os.Chmod(dir,0755);err!=nil{t.Fatal(err)}
    if _,err:=NewLocalP2PIdentityServer(filepath.Join(dir,"identity.sock"),f.db,f.key);err==nil{
        t.Fatal("non-private IPC directory accepted")
    }
}
