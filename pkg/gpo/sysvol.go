package gpo

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type GPPGroupsXML struct {
	XMLName xml.Name   `xml:"Groups"`
	Users   []GPPUser  `xml:"User"`
	Groups  []GPPGroup `xml:"Group"`
}

type GPPUser struct {
	Name      string        `xml:"name,attr"`
	Action    string        `xml:"action,attr"`
	NewName   string        `xml:"newName,attr"`
	Disabled  string        `xml:"disabled,attr"`
	NoChange  string        `xml:"noChange,attr"`
	SubLabels []GPPSubLabel `xml:"Properties"`
}

type GPPGroup struct {
	Name   string `xml:"name,attr"`
	Action string `xml:"action,attr"`
	Sid    string `xml:"sid,attr"`
}

type GPPSubLabel struct {
	UserName string `xml:"userName,attr"`
	Password string `xml:"cpassword,attr"`
	AcctDis  string `xml:"accountDisabled,attr"`
}

type GPPServicesXML struct {
	XMLName    xml.Name       `xml:"Services"`
	NTServices []GPPNTService `xml:"NTService"`
}

type GPPNTService struct {
	Name       string           `xml:"name,attr"`
	Action     string           `xml:"action,attr"`
	Properties *GPPServiceProps `xml:"Properties"`
}

type GPPServiceProps struct {
	ImagePath string `xml:"imagePath,attr"`
	Account   string `xml:"account,attr"`
	StartType string `xml:"startType,attr"`
	ErrorMode string `xml:"errorControl,attr"`
}

type GPPScheduledTasksXML struct {
	XMLName       xml.Name           `xml:"ScheduledTasks"`
	ImmediateTask []GPPScheduledTask `xml:"ImmediateTask"`
	Task          []GPPScheduledTask `xml:"Task"`
}

type GPPScheduledTask struct {
	Name        string                 `xml:"name,attr"`
	Action      string                 `xml:"action,attr"`
	UserContext string                 `xml:"userContext,attr"`
	RunAs       string                 `xml:"runAs,attr"`
	Properties  *GPPScheduledTaskProps `xml:"Properties"`
}

type GPPScheduledTaskProps struct {
	Command   string `xml:"command,attr"`
	Arguments string `xml:"arguments,attr"`
	Author    string `xml:"author,attr"`
	Enabled   string `xml:"enabled,attr"`
}

type GPPDataSourcesXML struct {
	XMLName    xml.Name        `xml:"DataSources"`
	DataSource []GPPDataSource `xml:"DataSource"`
}

type GPPDataSource struct {
	Name       string              `xml:"name,attr"`
	Action     string              `xml:"action,attr"`
	Properties *GPPDataSourceProps `xml:"Properties"`
}

type GPPDataSourceProps struct {
	DriverName string `xml:"driverName,attr"`
	Path       string `xml:"path,attr"`
}

type GPPDrivesXML struct {
	XMLName xml.Name   `xml:"Drives"`
	Drive   []GPPDrive `xml:"Drive"`
}

type GPPDrive struct {
	Name       string         `xml:"name,attr"`
	Action     string         `xml:"action,attr"`
	Properties *GPPDriveProps `xml:"Properties"`
}

type GPPDriveProps struct {
	Path   string `xml:"path,attr"`
	Action string `xml:"action,attr"`
	Label  string `xml:"label,attr"`
}

// MS14-025 static AES-256 key published by Microsoft in [MS-GPPREF].
// See https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/2c15cbf0-f086-4c74-8b70-1f2fa45dd4be
var gppDecryptKey = []byte{
	0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9,
	0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8,
	0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90,
	0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b,
}

func ParseGPPTemplates(gpoPath string, settings *GPOSettings) error {
	machinePath := filepath.Join(gpoPath, "Machine")
	userPath := filepath.Join(gpoPath, "User")

	parseDir := func(dir string, isComputer bool) {
		filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			base := strings.ToLower(info.Name())

			switch {
			case base == "groups.xml":
				parseGPPGroups(path, settings)
			case base == "services.xml":
				parseGPPServices(path, settings)
			case strings.Contains(base, "scheduledtasks.xml") || strings.Contains(base, "scheduledtask.xml"):
				parseGPPScheduledTasks(path, settings)
			case base == "dataSources.xml":
				parseGPPDataSources(path, settings)
			case base == "drives.xml":
				parseGPPDrives(path, settings)
			case ext == ".bat" || ext == ".ps1" || ext == ".cmd" || ext == ".vbs":
				parseGPSScript(path, ext, isComputer, settings)
			case ext == ".aas":
				parseGPPStartupScript(path, settings)
			}
			return nil
		})
	}

	if _, err := os.Stat(machinePath); err == nil {
		parseDir(machinePath, true)
	}
	if _, err := os.Stat(userPath); err == nil {
		parseDir(userPath, false)
	}

	return nil
}

func parseGPPGroups(path string, settings *GPOSettings) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var groupsXML GPPGroupsXML
	if err := xml.Unmarshal(data, &groupsXML); err != nil {
		return
	}

	for _, group := range groupsXML.Groups {
		lg := LocalGroup{
			Group: group.Name,
		}
		settings.LocalGroups = append(settings.LocalGroups, lg)
	}

	for _, user := range groupsXML.Users {
		if user.Disabled == "1" {
			continue
		}
		for _, sub := range user.SubLabels {
			if sub.Password != "" {
				lg := LocalGroup{
					Group:   user.Name,
					Members: []string{sub.UserName},
				}
				settings.LocalGroups = append(settings.LocalGroups, lg)
			}
		}
	}
}

func parseGPPServices(path string, settings *GPOSettings) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var servicesXML GPPServicesXML
	if err := xml.Unmarshal(data, &servicesXML); err != nil {
		return
	}

	for _, svc := range servicesXML.NTServices {
		if svc.Properties != nil {
			sc := ServiceConfig{
				Name:      svc.Name,
				Path:      svc.Properties.ImagePath,
				Account:   svc.Properties.Account,
				StartType: svc.Properties.StartType,
				ErrorMode: svc.Properties.ErrorMode,
			}
			settings.Services = append(settings.Services, sc)
		}
	}
}

func parseGPPScheduledTasks(path string, settings *GPOSettings) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var tasksXML GPPScheduledTasksXML
	if err := xml.Unmarshal(data, &tasksXML); err != nil {
		return
	}

	for _, task := range tasksXML.ImmediateTask {
		if task.Properties != nil {
			st := ScheduledTask{
				Name:        task.Name,
				Command:     task.Properties.Command,
				Arguments:   task.Properties.Arguments,
				Author:      task.Properties.Author,
				RunAs:       task.RunAs,
				TriggerType: "Immediate",
				UserContext: task.UserContext == "1",
				Enabled:     task.Properties.Enabled != "0",
			}
			settings.ScheduledTasks = append(settings.ScheduledTasks, st)
		}
	}

	for _, task := range tasksXML.Task {
		if task.Properties != nil {
			st := ScheduledTask{
				Name:        task.Name,
				Command:     task.Properties.Command,
				Arguments:   task.Properties.Arguments,
				Author:      task.Properties.Author,
				RunAs:       task.RunAs,
				TriggerType: "Scheduled",
				UserContext: task.UserContext == "1",
				Enabled:     task.Properties.Enabled != "0",
			}
			settings.ScheduledTasks = append(settings.ScheduledTasks, st)
		}
	}
}

func parseGPPDataSources(path string, settings *GPOSettings) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var dsXML GPPDataSourcesXML
	if err := xml.Unmarshal(data, &dsXML); err != nil {
		return
	}

	for _, ds := range dsXML.DataSource {
		if ds.Properties != nil {
			settings.DataSources = append(settings.DataSources, DataSourceConfig{
				Name:       ds.Name,
				DriverName: ds.Properties.DriverName,
				Path:       ds.Properties.Path,
				Action:     ds.Action,
			})
		}
	}
}

func parseGPPDrives(path string, settings *GPOSettings) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var drivesXML GPPDrivesXML
	if err := xml.Unmarshal(data, &drivesXML); err != nil {
		return
	}

	for _, drive := range drivesXML.Drive {
		if drive.Properties != nil {
			settings.Drives = append(settings.Drives, DriveConfig{
				Name:   drive.Name,
				Path:   drive.Properties.Path,
				Label:  drive.Properties.Label,
				Action: drive.Properties.Action,
			})
		}
	}
}

func parseGPSScript(path, ext string, isComputer bool, settings *GPOSettings) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	phase := "logon"
	if isComputer {
		phase = "startup"
	}
	if strings.Contains(path, "logoff") {
		phase = "logoff"
	}
	if strings.Contains(path, "shutdown") {
		phase = "shutdown"
	}

	script := GPOScript{
		Name:    filepath.Base(path),
		Content: string(data),
		Type:    ext,
		Phase:   phase,
	}
	settings.Scripts = append(settings.Scripts, script)
}

func parseGPPStartupScript(path string, settings *GPOSettings) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	script := GPOScript{
		Name:    filepath.Base(path),
		Content: string(data),
		Type:    ".aas",
		Phase:   "startup",
	}
	settings.Scripts = append(settings.Scripts, script)
}

var reCPassword = regexp.MustCompile(`(?:cpassword|CPassword)[=]["']([^"']+)["']`)
var reUserName = regexp.MustCompile(`(?:userName|UserName)[=]["']([^"']+)["']`)

func ExtractGPPPasswords(gpoPath string, gpoName string) []GPPPassword {
	var passwords []GPPPassword

	xmlFiles := []string{
		"Groups.xml",
		"Services.xml",
		"ScheduledTasks.xml",
		"DataSources.xml",
		"Drives.xml",
		"Printers.xml",
	}

	for _, xmlFile := range xmlFiles {
		filepath.Walk(gpoPath, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if strings.EqualFold(info.Name(), xmlFile) {
				extractFromFile(path, gpoName, &passwords)
			}
			return nil
		})
	}

	return passwords
}

func extractFromFile(path, gpoName string, passwords *[]GPPPassword) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	content := string(data)

	cPasswords := reCPassword.FindAllStringSubmatch(content, -1)
	userNames := reUserName.FindAllStringSubmatch(content, -1)

	for i, match := range cPasswords {
		gpp := GPPPassword{
			GPOName:   gpoName,
			FilePath:  path,
			CPassword: match[1],
		}
		if i < len(userNames) {
			gpp.Username = userNames[i][1]
		}
		decrypted, err := decryptGPPPassword(match[1])
		if err == nil {
			gpp.Password = decrypted
			gpp.Decrypted = true
		}
		*passwords = append(*passwords, gpp)
	}
}

// decryptGPPPassword decrypts a GPP cpassword value using the MS14-025 static
// AES-256-CBC key with a zero IV. See https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/2c15cbf0-f086-4c74-8b70-1f2fa45dd4be
func decryptGPPPassword(cpassword string) (string, error) {
	// GPP base64 may omit padding
	switch len(cpassword) % 4 {
	case 2:
		cpassword += "=="
	case 3:
		cpassword += "="
	}
	data, err := base64.StdEncoding.DecodeString(cpassword)
	if err != nil {
		return "", fmt.Errorf("base64 decode: %w", err)
	}
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return "", fmt.Errorf("invalid ciphertext length: %d", len(data))
	}

	c, err := aes.NewCipher(gppDecryptKey)
	if err != nil {
		return "", fmt.Errorf("create AES cipher: %w", err)
	}

	iv := make([]byte, aes.BlockSize) // zero IV per MS14-025
	mode := cipher.NewCBCDecrypter(c, iv)
	decrypted := make([]byte, len(data))
	mode.CryptBlocks(decrypted, data)

	// Remove PKCS7 padding
	if len(decrypted) > 0 {
		padLen := int(decrypted[len(decrypted)-1])
		if padLen > 0 && padLen <= aes.BlockSize && len(decrypted) >= padLen {
			decrypted = decrypted[:len(decrypted)-padLen]
		}
	}

	return string(decrypted), nil
}
