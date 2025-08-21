package main

import (
	"crypto/tls"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	_ "strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
)

//go:embed static/*
var staticFiles embed.FS

//go:embed cert.pem key.pem
var certFiles embed.FS

// ===== JWT CONFIG =====
var jwtSecret = []byte("replace-me-with-256-bit-secret") // store safely

type Claims struct {
	Room string `json:"room"`
	Role string `json:"role"`
	Sub  string `json:"sub"`
	jwt.RegisteredClaims
}

// ===== ROOM STATE =====
type Room struct {
	Broadcaster *websocket.Conn
	Viewers     map[string]*websocket.Conn
	Mutex       sync.Mutex
}

var rooms = make(map[string]*Room)
var roomsMu sync.Mutex

// ===== UPGRADE =====
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true }, // trust LAN
}

type RoomMeta struct {
	Password  string
	CreatedAt time.Time
}

var roomMeta = make(map[string]*RoomMeta)
var roomMetaMu sync.Mutex

// ===== WS HANDLER =====
func wsHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	roomID := vars["room"]
	role := vars["role"]

	tokenStr := r.URL.Query().Get("token")
	viewerID := r.URL.Query().Get("id")

	// Verify token
	claims := &Claims{}
	_, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		return jwtSecret, nil
	})
	if err != nil || claims.Room != roomID || claims.Role != role {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if claims.ExpiresAt != nil && claims.ExpiresAt.Time.Before(time.Now()) {
		http.Error(w, "token expired", http.StatusUnauthorized)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	roomsMu.Lock()
	room, ok := rooms[roomID]
	if !ok {
		room = &Room{Viewers: make(map[string]*websocket.Conn)}
		rooms[roomID] = room
	}
	roomsMu.Unlock()

	if role == "broadcaster" {
		handleBroadcaster(room, conn)
	} else if role == "viewer" {
		if viewerID == "" {
			conn.Close()
			return
		}
		handleViewer(room, conn, viewerID)
	} else {
		conn.Close()
	}
}

// ===== BROADCASTER LOOP =====
func handleBroadcaster(room *Room, conn *websocket.Conn) {
	room.Mutex.Lock()
	if room.Broadcaster != nil {
		room.Mutex.Unlock()
		conn.Close()
		return
	}
	room.Broadcaster = conn
	room.Mutex.Unlock()

	defer func() {
		room.Mutex.Lock()
		room.Broadcaster = nil
		// notify viewers stream ended
		for _, v := range room.Viewers {
			_ = v.WriteJSON(map[string]interface{}{"type": "ended"})
		}
		room.Mutex.Unlock()
		conn.Close()
	}()

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			break
		}
		var data map[string]interface{}
		if json.Unmarshal(msg, &data) != nil {
			continue
		}
		t, _ := data["type"].(string)

		switch t {
		case "answer", "ice":
			if viewerID, ok := data["viewerId"].(string); ok {
				room.Mutex.Lock()
				if v, exists := room.Viewers[viewerID]; exists {
					_ = v.WriteMessage(websocket.TextMessage, msg)
				}
				room.Mutex.Unlock()
			}
		case "chat":
			broadcastChat(room, msg, true)
		}
	}
}

// ===== VIEWER LOOP =====
func handleViewer(room *Room, conn *websocket.Conn, viewerID string) {
	room.Mutex.Lock()
	room.Viewers[viewerID] = conn
	// notify broadcaster
	if room.Broadcaster != nil {
		_ = room.Broadcaster.WriteJSON(map[string]interface{}{
			"type":     "viewer-joined",
			"viewerId": viewerID,
		})
	}
	room.Mutex.Unlock()

	defer func() {
		room.Mutex.Lock()
		delete(room.Viewers, viewerID)
		if room.Broadcaster != nil {
			_ = room.Broadcaster.WriteJSON(map[string]interface{}{
				"type":     "viewer-left",
				"viewerId": viewerID,
			})
		}
		room.Mutex.Unlock()
		conn.Close()
	}()

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			break
		}
		var data map[string]interface{}
		if json.Unmarshal(msg, &data) != nil {
			continue
		}
		t, _ := data["type"].(string)

		switch t {
		case "offer", "ice":
			room.Mutex.Lock()
			if room.Broadcaster != nil {
				_ = room.Broadcaster.WriteMessage(websocket.TextMessage, msg)
			}
			room.Mutex.Unlock()
		case "chat":
			broadcastChat(room, msg, true)
		}

	}
}

// ===== CHAT BROADCAST =====
func broadcastChat(room *Room, msg []byte, includeBroadcaster bool) {
	room.Mutex.Lock()
	defer room.Mutex.Unlock()

	for _, v := range room.Viewers {
		_ = v.WriteMessage(websocket.TextMessage, msg)
	}
	if includeBroadcaster && room.Broadcaster != nil {
		_ = room.Broadcaster.WriteMessage(websocket.TextMessage, msg)
	}
}

// ---- HOME PAGE ----
func homeHandler(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "./static/index.html")
}

// ---- CREATE ROOM ----
func createHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	room := r.Form.Get("room")
	pass := r.Form.Get("password")

	if room == "" || pass == "" {
		http.Error(w, "missing fields", 400)
		return
	}

	roomMetaMu.Lock()
	roomMeta[room] = &RoomMeta{Password: pass, CreatedAt: time.Now()}
	roomMetaMu.Unlock()

	token := makeToken(room, "broadcaster", "broadcaster", 600)
	redirect := "/static/broadcast.html?room=" + url.QueryEscape(room) + "&token=" + url.QueryEscape(token)
	http.Redirect(w, r, redirect, http.StatusFound)
}

// ---- JOIN ROOM ----
func joinHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	room := r.Form.Get("room")
	pass := r.Form.Get("password")
	name := r.Form.Get("name")

	roomMetaMu.Lock()
	meta, ok := roomMeta[room]
	roomMetaMu.Unlock()

	if !ok || meta.Password != pass {
		http.Error(w, "invalid room or password", 401)
		return
	}

	if name == "" {
		name = "viewer"
	}
	token := makeToken(room, "viewer", name, 600)
	redirect := "/static/watch.html?room=" + url.QueryEscape(room) + "&id=" + url.QueryEscape(name) + "&token=" + url.QueryEscape(token)
	http.Redirect(w, r, redirect, http.StatusFound)
}

// ---- TOKEN MINT ----
func makeToken(room, role, sub string, ttlSec int64) string {
	claims := jwt.MapClaims{
		"room": room,
		"role": role,
		"sub":  sub,
		"exp":  time.Now().Add(time.Duration(ttlSec) * time.Second).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	t, _ := token.SignedString(jwtSecret)
	return t
}

// ---- LIST ROOMS ----
func roomsHandler(w http.ResponseWriter, r *http.Request) {
	roomMetaMu.Lock()
	defer roomMetaMu.Unlock()

	type RoomInfo struct {
		Name      string    `json:"name"`
		CreatedAt time.Time `json:"created_at"`
	}
	var list []RoomInfo
	for name, meta := range roomMeta {
		list = append(list, RoomInfo{Name: name, CreatedAt: meta.CreatedAt})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(list)
}

func getLocalIPs() ([]string, error) {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		// skip down or loopback interfaces
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			ip = ip.To4()
			if ip == nil {
				continue // skip IPv6
			}
			ips = append(ips, ip.String())
		}
	}
	return ips, nil
}

// ===== MAIN =====
func main() {
	r := mux.NewRouter()
	r.HandleFunc("/", homeHandler)
	r.HandleFunc("/create", createHandler).Methods("POST")
	r.HandleFunc("/join", joinHandler).Methods("POST")
	r.HandleFunc("/ws/{room}/{role}", wsHandler)
	r.HandleFunc("/rooms", roomsHandler).Methods("GET")

	// Serve static HTML/JS
	staticContent, _ := fs.Sub(staticFiles, "static")
	r.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServer(http.FS(staticContent))))

	host := flag.String("host", "", "Hostname or IP to bind the server (optional, defaults to local LAN IP)")
	port := flag.Int("port", 8443, "Port to run the server on")
	flag.Parse()

	bindHost := *host
	addr := fmt.Sprintf("%s:%d", bindHost, *port)

	// Extract embedded PEM files to memory (needed for ListenAndServeTLS)
	certData, _ := certFiles.ReadFile("cert.pem")
	keyData, _ := certFiles.ReadFile("key.pem")

	cert, err := tls.X509KeyPair(certData, keyData)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Listening on", addr)

	srv := &http.Server{
		Addr:    addr,
		Handler: r,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
		},
	}

	fmt.Println("Server running on the following LAN IPs:")
	fmt.Printf("  https://%s:%d/\n", bindHost, *port)

	log.Fatal(srv.ListenAndServeTLS("", ""))
}
