package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type dbTestRequest struct {
	Driver     string `json:"driver"`
	Host       string `json:"host"`
	Port       string `json:"port"`
	DBName     string `json:"db_name"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	SQLitePath string `json:"sqlite_path"`
}

func (s *Server) handleTestDatabaseConnection(c *gin.Context) {
	var req dbTestRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请求参数格式错误"})
		return
	}

	driver := strings.ToLower(strings.TrimSpace(req.Driver))
	if driver == "pgsql" {
		driver = "postgres"
	}

	var dialector gorm.Dialector
	var versionSQL string

	switch driver {
	case "sqlite":
		p := strings.TrimSpace(req.SQLitePath)
		if p == "" {
			c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请填写 SQLite 文件路径"})
			return
		}
		dir := filepath.Dir(p)
		if dir != "" && dir != "." {
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": fmt.Sprintf("SQLite 所在目录不存在或不可访问: %s", dir)})
				return
			}
		}
		dialector = sqlite.Open(p + "?_journal_mode=WAL&_busy_timeout=3000")
		versionSQL = "SELECT sqlite_version()"

	case "mysql":
		host := strings.TrimSpace(req.Host)
		portNum, err := strconv.Atoi(strings.TrimSpace(req.Port))
		if host == "" || err != nil || portNum < 1 || portNum > 65535 {
			c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请填写有效的 MySQL 主机地址与端口 (1-65535)"})
			return
		}
		user := strings.TrimSpace(req.Username)
		dbName := strings.TrimSpace(req.DBName)
		if user == "" || dbName == "" {
			c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请填写 MySQL 用户名与数据库名"})
			return
		}
		dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=True&loc=Local&timeout=5s&readTimeout=5s&writeTimeout=5s",
			user, req.Password, host, portNum, dbName)
		dialector = mysql.Open(dsn)
		versionSQL = "SELECT VERSION()"

	case "postgres":
		host := strings.TrimSpace(req.Host)
		portNum, err := strconv.Atoi(strings.TrimSpace(req.Port))
		if host == "" || err != nil || portNum < 1 || portNum > 65535 {
			c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请填写有效的 PostgreSQL 主机地址与端口 (1-65535)"})
			return
		}
		user := strings.TrimSpace(req.Username)
		dbName := strings.TrimSpace(req.DBName)
		if user == "" || dbName == "" {
			c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "请填写 PostgreSQL 用户名与数据库名"})
			return
		}
		dsn := fmt.Sprintf("host=%s user=%s password=%s dbname=%s port=%d sslmode=disable connect_timeout=5 TimeZone=Asia/Shanghai",
			host, user, req.Password, dbName, portNum)
		dialector = postgres.Open(dsn)
		versionSQL = "SELECT version()"

	default:
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "不支持的数据库类型（支持 sqlite / mysql / postgres）"})
		return
	}

	started := time.Now()
	testDB, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": fmt.Sprintf("数据库连接失败: %v", err)})
		return
	}
	sqlDB, err := testDB.DB()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": fmt.Sprintf("获取底层连接句柄失败: %v", err)})
		return
	}
	defer sqlDB.Close()

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": fmt.Sprintf("数据库连通性测试失败: %v", err)})
		return
	}

	var version string
	_ = sqlDB.QueryRowContext(ctx, versionSQL).Scan(&version)
	if len(version) > 80 {
		version = version[:80]
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":         true,
		"driver":     driver,
		"version":    version,
		"latency_ms": time.Since(started).Milliseconds(),
		"message":    fmt.Sprintf("真实连接成功（%s %s，耗时 %dms）", strings.ToUpper(driver), version, time.Since(started).Milliseconds()),
	})
}
