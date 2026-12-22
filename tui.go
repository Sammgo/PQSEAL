package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// styles

var (
	purple   = lipgloss.Color("99")
	pink     = lipgloss.Color("213")
	cyan     = lipgloss.Color("86")
	green    = lipgloss.Color("82")
	red      = lipgloss.Color("196")
	grey     = lipgloss.Color("240")
	white    = lipgloss.Color("255")
	darkGrey = lipgloss.Color("235")

	bannerStyle = lipgloss.NewStyle().
			Foreground(purple).
			Bold(true)

	boxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(purple).
			Padding(0, 2)

	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(pink)

	selectedStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(cyan)

	dimStyle = lipgloss.NewStyle().
			Foreground(grey)

	labelStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(white)

	hintStyle = lipgloss.NewStyle().
			Italic(true).
			Foreground(grey)

	successStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(green)

	errorStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(red)

	accentStyle = lipgloss.NewStyle().
			Foreground(cyan)

	keyStyle = lipgloss.NewStyle().
			Foreground(pink).
			Bold(true)
)

//  ASCII banner
const banner = ` ██████╗  ██████╗ ███████╗███████╗ █████╗ ██╗
 ██╔══██╗██╔═══██╗██╔════╝██╔════╝██╔══██╗██║
 ██████╔╝██║   ██║███████╗█████╗  ███████║██║
 ██╔═══╝ ██║▄▄ ██║╚════██║██╔══╝  ██╔══██║██║
 ██║     ╚██████╔╝███████║███████╗██║  ██║███████╗
 ╚═╝      ╚══▀▀═╝ ╚══════╝╚══════╝╚═╝  ╚═╝╚══════╝`

const subtitle = "Post-Quantum Secure File Encryption"

//  pages
const (
	pgHome = iota
	pgSchemeSelect
	pgModuleLWEConfig
	pgRingLWRConfig
	pgKeyName
	pgSealSelfForm
	pgEncryptForm
	pgDecryptForm
	pgSpinner
	pgSuccess
	pgError
	pgAbout
)

// actions 
const (
	actKeygen = iota
	actSealSelf
	actEncrypt
	actDecrypt
)

//  messages
type doneMsg struct {
	err     error
	message string
}

//  model 
type app struct {
	page     int
	action   int
	cursor   int
	schemeID byte

	// form state
	inputs   []textinput.Model
	focusIdx int

	// configured params
	params Parameters

	// async
	spin    spinner.Model
	loading bool

	// result
	result string
	errMsg string

	width  int
	height int
}

func initialModel() app {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(purple)

	return app{
		page:     pgHome,
		schemeID: SchemeIDModuleLWE,
		params:   DefaultParameters(),
		spin:     sp,
	}
}

//  Init
func (a app) Init() tea.Cmd {
	return nil
}

// Update 
func (a app) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {

	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		return a, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		a.spin, cmd = a.spin.Update(msg)
		return a, cmd

	case doneMsg:
		a.loading = false
		if msg.err != nil {
			a.errMsg = msg.err.Error()
			a.page = pgError
		} else {
			a.result = msg.message
			a.page = pgSuccess
		}
		return a, nil

	case tea.KeyMsg:
		return a.handleKey(msg)
	}

	// propagate input updates
	if a.page == pgModuleLWEConfig || a.page == pgRingLWRConfig ||
		a.page == pgKeyName || a.page == pgSealSelfForm ||
		a.page == pgEncryptForm || a.page == pgDecryptForm {
		cmds := make([]tea.Cmd, len(a.inputs))
		for i := range a.inputs {
			a.inputs[i], cmds[i] = a.inputs[i].Update(msg)
		}
		return a, tea.Batch(cmds...)
	}

	return a, nil
}

func (a app) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch a.page {

	//  home menu 

	
	case pgHome:
		items := []string{"Generate Keypair", "Seal Own File", "Encrypt File", "Decrypt File", "About", "Exit"}
		switch msg.String() {
		case "up", "k":
			if a.cursor > 0 {
				a.cursor--
			}
		case "down", "j":
			if a.cursor < len(items)-1 {
				a.cursor++
			}
		case "1":
			a.cursor = 0
			return a.selectHome()
		case "2":
			a.cursor = 1
			return a.selectHome()
		case "3":
			a.cursor = 2
			return a.selectHome()
		case "4":
			a.cursor = 3
			return a.selectHome()
		case "5":
			a.cursor = 4
			return a.selectHome()
		case "6", "q", "ctrl+c":
			return a, tea.Quit
		case "enter", " ":
			return a.selectHome()
		}

	//  scheme select
	case pgSchemeSelect:
		items := []string{"Module-LWE  (lattice, configurable k/N/σ)", "Ring-LWR    (rounding-based, deterministic)", "Default     (128-bit Module-LWE, no config)"}
		switch msg.String() {
		case "up", "k":
			if a.cursor > 0 {
				a.cursor--
			}
		case "down", "j":
			if a.cursor < len(items)-1 {
				a.cursor++
			}
		case "enter", " ":
			return a.selectScheme()
		case "esc":
			a.page = pgHome
			a.cursor = 0
		}

	//  param config forms
	case pgModuleLWEConfig, pgRingLWRConfig:
		switch msg.String() {
		case "tab", "down":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx + 1) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "shift+tab", "up":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx - 1 + len(a.inputs)) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "enter":
			if a.focusIdx < len(a.inputs)-1 {
				a.inputs[a.focusIdx].Blur()
				a.focusIdx++
				a.inputs[a.focusIdx].Focus()
			} else {
				return a.applyParams()
			}
		case "esc":
			a.page = pgSchemeSelect
			a.cursor = 0
		default:
			var cmd tea.Cmd
			a.inputs[a.focusIdx], cmd = a.inputs[a.focusIdx].Update(msg)
			return a, cmd
		}

	//  key name form 
	case pgKeyName:
		switch msg.String() {
		case "enter":
			return a.runKeygen()
		case "esc":
			a.page = pgSchemeSelect
			a.cursor = 0
		default:
			var cmd tea.Cmd
			a.inputs[0], cmd = a.inputs[0].Update(msg)
			return a, cmd
		}

	//  seal own file form 
	case pgSealSelfForm:
		switch msg.String() {
		case "tab", "down":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx + 1) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "shift+tab", "up":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx - 1 + len(a.inputs)) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "enter":
			if a.focusIdx < len(a.inputs)-1 {
				a.inputs[a.focusIdx].Blur()
				a.focusIdx++
				a.inputs[a.focusIdx].Focus()
			} else {
				return a.runSealSelf()
			}
		case "esc":
			a.page = pgHome
			a.cursor = 1
		default:
			var cmd tea.Cmd
			a.inputs[a.focusIdx], cmd = a.inputs[a.focusIdx].Update(msg)
			return a, cmd
		}

	//  encrypt form 
	case pgEncryptForm:
		switch msg.String() {
		case "tab", "down":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx + 1) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "shift+tab", "up":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx - 1 + len(a.inputs)) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "enter":
			if a.focusIdx < len(a.inputs)-1 {
				a.inputs[a.focusIdx].Blur()
				a.focusIdx++
				a.inputs[a.focusIdx].Focus()
			} else {
				return a.runEncrypt()
			}
		case "esc":
			a.page = pgHome
			a.cursor = 2
		default:
			var cmd tea.Cmd
			a.inputs[a.focusIdx], cmd = a.inputs[a.focusIdx].Update(msg)
			return a, cmd
		}

	//  decrypt form
	case pgDecryptForm:
		switch msg.String() {
		case "tab", "down":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx + 1) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "shift+tab", "up":
			a.inputs[a.focusIdx].Blur()
			a.focusIdx = (a.focusIdx - 1 + len(a.inputs)) % len(a.inputs)
			a.inputs[a.focusIdx].Focus()
		case "enter":
			if a.focusIdx < len(a.inputs)-1 {
				a.inputs[a.focusIdx].Blur()
				a.focusIdx++
				a.inputs[a.focusIdx].Focus()
			} else {
				return a.runDecrypt()
			}
		case "esc":
			a.page = pgHome
			a.cursor = 3
		default:
			var cmd tea.Cmd
			a.inputs[a.focusIdx], cmd = a.inputs[a.focusIdx].Update(msg)
			return a, cmd
		}

	//  result / error
	case pgSuccess, pgError:
		switch msg.String() {
		case "enter", "esc", " ", "q":
			a.page = pgHome
			a.cursor = 0
		case "ctrl+c":
			return a, tea.Quit
		}

	//  about
	case pgAbout:
		switch msg.String() {
		case "enter", "esc", " ", "q":
			a.page = pgHome
			a.cursor = 0
		case "ctrl+c":
			return a, tea.Quit
		}
	}

	if msg.String() == "ctrl+c" {
		return a, tea.Quit
	}
	return a, nil
}

//  navigation helpers 

func (a app) selectHome() (tea.Model, tea.Cmd) {
	switch a.cursor {
	case 0: // Generate Keypair
		a.action = actKeygen
		a.page = pgSchemeSelect
		a.cursor = 0
	case 1: // Seal Own File
		a.action = actSealSelf
		a.page = pgSealSelfForm
		a.inputs = makeSealSelfInputs()
		a.focusIdx = 0
		a.inputs[0].Focus()
	case 2: // Encrypt File
		a.action = actEncrypt
		a.page = pgEncryptForm
		a.inputs = makeEncryptInputs()
		a.focusIdx = 0
		a.inputs[0].Focus()
	case 3: // Decrypt File
		a.action = actDecrypt
		a.page = pgDecryptForm
		a.inputs = makeDecryptInputs()
		a.focusIdx = 0
		a.inputs[0].Focus()
	case 4: // About
		a.page = pgAbout
	case 5: // Exit
		return a, tea.Quit
	}
	return a, nil
}

func (a app) selectScheme() (tea.Model, tea.Cmd) {
	switch a.cursor {
	case 0: // Module-LWE
		a.schemeID = SchemeIDModuleLWE
		a.page = pgModuleLWEConfig
		a.inputs = makeModuleLWEInputs(a.params)
		a.focusIdx = 0
		a.inputs[0].Focus()
	case 1: // Ring-LWR
		a.schemeID = SchemeIDRingLWR
		a.page = pgRingLWRConfig
		lwr := DefaultParameters()
		lwr.UseRingLWR = true
		lwr.RoundingBits = 10
		a.params = lwr
		a.inputs = makeRingLWRInputs(a.params)
		a.focusIdx = 0
		a.inputs[0].Focus()
	case 2: // Defaults
		a.schemeID = SchemeIDModuleLWE
		a.params = SecurityParameters128()
		a.page = pgKeyName
		a.inputs = makeKeyNameInput()
		a.focusIdx = 0
		a.inputs[0].Focus()
	}
	return a, nil
}

func (a app) applyParams() (tea.Model, tea.Cmd) {
	if a.page == pgModuleLWEConfig {
		n, err1 := strconv.Atoi(strings.TrimSpace(a.inputs[0].Value()))
		q, err2 := strconv.ParseUint(strings.TrimSpace(a.inputs[1].Value()), 10, 64)
		p, err3 := strconv.ParseUint(strings.TrimSpace(a.inputs[2].Value()), 10, 64)
		sigma, err4 := strconv.ParseFloat(strings.TrimSpace(a.inputs[3].Value()), 64)
		k, err5 := strconv.Atoi(strings.TrimSpace(a.inputs[4].Value()))
		for _, e := range []error{err1, err2, err3, err4, err5} {
			if e != nil {
				a.errMsg = "invalid parameter: " + e.Error()
				a.page = pgError
				return a, nil
			}
		}
		a.params = Parameters{N: n, Q: q, P: p, Sigma: sigma, ModuleRank: k, UseRingLWR: false}
	} else {
		n, err1 := strconv.Atoi(strings.TrimSpace(a.inputs[0].Value()))
		q, err2 := strconv.ParseUint(strings.TrimSpace(a.inputs[1].Value()), 10, 64)
		bits, err3 := strconv.Atoi(strings.TrimSpace(a.inputs[2].Value()))
		for _, e := range []error{err1, err2, err3} {
			if e != nil {
				a.errMsg = "invalid parameter: " + e.Error()
				a.page = pgError
				return a, nil
			}
		}
		a.params = Parameters{N: n, Q: q, P: 256, Sigma: 0.5, ModuleRank: 1, UseRingLWR: true, RoundingBits: bits}
	}
	a.page = pgKeyName
	a.inputs = makeKeyNameInput()
	a.focusIdx = 0
	a.inputs[0].Focus()
	return a, nil
}

//  async operations 

func (a app) runKeygen() (tea.Model, tea.Cmd) {
	name := strings.TrimSpace(a.inputs[0].Value())
	if name == "" {
		a.errMsg = "key name cannot be empty"
		a.page = pgError
		return a, nil
	}
	params := a.params
	schemeID := a.schemeID
	a.page = pgSpinner
	a.loading = true
	return a, tea.Batch(
		a.spin.Tick,
		func() tea.Msg {
			pke, _, _, err := rebuildScheme(params, schemeID)
			if err != nil {
				return doneMsg{err: err}
			}
			_ = pke
			var pkeScheme PKEScheme
			var err2 error
			if schemeID == SchemeIDModuleLWE {
				pkeScheme, err2 = NewModuleLWEScheme(params)
			} else {
				pkeScheme, err2 = NewRingLWRScheme(params)
			}
			if err2 != nil {
				return doneMsg{err: err2}
			}
			fo := NewFOTransform(pkeScheme)
			kem := NewKEM(fo)
			ek, dk, err3 := kem.KEMKeyGen()
			if err3 != nil {
				return doneMsg{err: err3}
			}
			pubPath := filepath.Join("keys", name+".pub")
			secPath := filepath.Join("keys", name+".key")
			if err := SavePublicKey(pubPath, ek, schemeID); err != nil {
				return doneMsg{err: fmt.Errorf("saving public key: %w", err)}
			}
			if err := SaveSecretKey(secPath, dk, schemeID); err != nil {
				os.Remove(pubPath)
				return doneMsg{err: fmt.Errorf("saving secret key: %w", err)}
			}
			scheme := "Module-LWE"
			if schemeID == SchemeIDRingLWR {
				scheme = "Ring-LWR"
			}
			return doneMsg{message: fmt.Sprintf(
				"Keypair generated (%s)\n\n  Public key : %s\n  Secret key : %s\n\nShare %s with anyone who needs to encrypt files for you.",
				scheme, pubPath, secPath, pubPath,
			)}
		},
	)
}

func (a app) runSealSelf() (tea.Model, tea.Cmd) {
	keyName := strings.TrimSpace(a.inputs[0].Value())
	inName := strings.TrimSpace(a.inputs[1].Value())
	outName := strings.TrimSpace(a.inputs[2].Value())
	if keyName == "" || inName == "" || outName == "" {
		a.errMsg = "all fields are required"
		a.page = pgError
		return a, nil
	}
	inFile := filepath.Join("files", inName)
	outFile := filepath.Join("files", outName)
	pubKey := filepath.Join("keys", keyName+".pub")
	a.page = pgSpinner
	a.loading = true
	a.action = actSealSelf
	return a, tea.Batch(
		a.spin.Tick,
		func() tea.Msg {
			ek, kem, err := LoadPublicKey(pubKey)
			if err != nil {
				return doneMsg{err: fmt.Errorf("loading public key %s: %w", pubKey, err)}
			}
			schemeID := SchemeIDModuleLWE
			if ek.PKE.Params.UseRingLWR {
				schemeID = SchemeIDRingLWR
			}
			if err := SealFile(ek, kem, schemeID, inFile, outFile); err != nil {
				return doneMsg{err: err}
			}
			info, _ := os.Stat(outFile)
			size := int64(0)
			if info != nil {
				size = info.Size()
			}
			return doneMsg{message: fmt.Sprintf(
				"File sealed for personal storage\n\n  Input  : %s (deleted)\n  Output : %s (%d bytes)\n\nTo unseal, use Decrypt File with:\n  keys/%s.pub  and  keys/%s.key",
				inFile, outFile, size, keyName, keyName,
			)}
		},
	)
}

func (a app) runEncrypt() (tea.Model, tea.Cmd) {
	pubName := strings.TrimSpace(a.inputs[0].Value())
	inName := strings.TrimSpace(a.inputs[1].Value())
	outName := strings.TrimSpace(a.inputs[2].Value())
	if pubName == "" || inName == "" || outName == "" {
		a.errMsg = "all fields are required"
		a.page = pgError
		return a, nil
	}
	pubKey := filepath.Join("keys", pubName)
	inFile := filepath.Join("files", inName)
	outFile := filepath.Join("files", outName)
	a.page = pgSpinner
	a.loading = true
	return a, tea.Batch(
		a.spin.Tick,
		func() tea.Msg {
			ek, kem, err := LoadPublicKey(pubKey)
			if err != nil {
				return doneMsg{err: fmt.Errorf("loading public key: %w", err)}
			}
			schemeID := SchemeIDModuleLWE
			if ek.PKE.Params.UseRingLWR {
				schemeID = SchemeIDRingLWR
			}
			if err := SealFile(ek, kem, schemeID, inFile, outFile); err != nil {
				return doneMsg{err: err}
			}
			info, _ := os.Stat(outFile)
			size := int64(0)
			if info != nil {
				size = info.Size()
			}
			return doneMsg{message: fmt.Sprintf(
				"File encrypted successfully\n\n  Input  : %s (deleted)\n  Output : %s (%d bytes)\n\nOnly the holder of the matching secret key can decrypt this.",
				inFile, outFile, size,
			)}
		},
	)
}

func (a app) runDecrypt() (tea.Model, tea.Cmd) {
	pubName := strings.TrimSpace(a.inputs[0].Value())
	secName := strings.TrimSpace(a.inputs[1].Value())
	inName := strings.TrimSpace(a.inputs[2].Value())
	outName := strings.TrimSpace(a.inputs[3].Value())
	if pubName == "" || secName == "" || inName == "" || outName == "" {
		a.errMsg = "all fields are required"
		a.page = pgError
		return a, nil
	}
	pubKey := filepath.Join("keys", pubName)
	secKey := filepath.Join("keys", secName)
	inFile := filepath.Join("files", inName)
	outFile := filepath.Join("files", outName)
	a.page = pgSpinner
	a.loading = true
	return a, tea.Batch(
		a.spin.Tick,
		func() tea.Msg {
			ek, kem, err := LoadPublicKey(pubKey)
			if err != nil {
				return doneMsg{err: fmt.Errorf("loading public key: %w", err)}
			}
			dk, err := LoadSecretKey(secKey)
			if err != nil {
				return doneMsg{err: fmt.Errorf("loading secret key: %w", err)}
			}
			if err := UnsealFile(ek, dk, kem, inFile, outFile); err != nil {
				return doneMsg{err: err}
			}
			info, _ := os.Stat(outFile)
			size := int64(0)
			if info != nil {
				size = info.Size()
			}
			return doneMsg{message: fmt.Sprintf(
				"File decrypted successfully\n\n  Input  : %s (deleted)\n  Output : %s (%d bytes)",
				inFile, outFile, size,
			)}
		},
	)
}

//  View 

func (a app) View() string {
	var b strings.Builder

	// Banner (always shown)
	b.WriteString(bannerStyle.Render(banner))
	b.WriteString("\n")
	b.WriteString(dimStyle.Render("  " + subtitle))
	b.WriteString("\n\n")

	switch a.page {
	case pgHome:
		b.WriteString(a.viewHome())
	case pgSchemeSelect:
		b.WriteString(a.viewSchemeSelect())
	case pgModuleLWEConfig:
		b.WriteString(a.viewModuleLWEConfig())
	case pgRingLWRConfig:
		b.WriteString(a.viewRingLWRConfig())
	case pgKeyName:
		b.WriteString(a.viewKeyName())
	case pgSealSelfForm:
		b.WriteString(a.viewSealSelfForm())
	case pgEncryptForm:
		b.WriteString(a.viewEncryptForm())
	case pgDecryptForm:
		b.WriteString(a.viewDecryptForm())
	case pgSpinner:
		b.WriteString(a.viewSpinner())
	case pgSuccess:
		b.WriteString(a.viewSuccess())
	case pgError:
		b.WriteString(a.viewError())
	case pgAbout:
		b.WriteString(a.viewAbout())
	}

	return b.String()
}

//  per-page views 

func (a app) viewHome() string {
	items := []string{
		"  Generate Keypair  ",
		"  Seal Own File     ",
		"  Encrypt File      ",
		"  Decrypt File      ",
		"  About             ",
		"  Exit              ",
	}
	keys := []string{"1", "2", "3", "4", "5", "6"}
	var b strings.Builder
	b.WriteString(titleStyle.Render("  Main Menu") + "\n\n")
	for i, item := range items {
		if i == a.cursor {
			b.WriteString(selectedStyle.Render("  ▶ " + item))
		} else {
			b.WriteString(dimStyle.Render("    " + item))
		}
		b.WriteString(dimStyle.Render("  [" + keys[i] + "]"))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(dimStyle.Render("  ↑/↓  navigate   Enter  select"))
	b.WriteString("\n\n")
	b.WriteString(hintStyle.Render("  Drop files into files/   Keys are stored in keys/   Enter filenames only, not full paths"))
	return b.String()
}

func (a app) viewSchemeSelect() string {
	items := []string{
		"Module-LWE   lattice, configurable k/N/σ",
		"Ring-LWR     rounding-based, deterministic",
		"Defaults     128-bit Module-LWE, skip config",
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render("  Select Scheme") + "\n\n")
	for i, item := range items {
		if i == a.cursor {
			b.WriteString(selectedStyle.Render("  ▶  " + item))
		} else {
			b.WriteString(dimStyle.Render("     " + item))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(dimStyle.Render("  ↑/↓  navigate   Enter  select   Esc  back"))
	return b.String()
}

func (a app) viewModuleLWEConfig() string {
	labels := []string{"Ring Dimension (N)", "Ciphertext Modulus (Q)", "Plaintext Modulus (P)", "Gaussian Error (σ)", "Module Rank (k)"}
	hints := []string{
		"Power of 2 (128–8192). Larger = more secure & slower.",
		"Prime satisfying Q ≡ 1 (mod 2N). Default 65537 works for N ≤ 32768.",
		"256 = full byte range (one byte per polynomial coefficient).",
		"Standard deviation of error. 0.5 = small; 3.2 = NIST-like.",
		"2 ≈ 128-bit   3 ≈ 192-bit   4 ≈ 256-bit security.",
	}
	return renderParamForm("  Configure Module-LWE Parameters", labels, hints, a.inputs, a.focusIdx)
}

func (a app) viewRingLWRConfig() string {
	labels := []string{"Ring Dimension (N)", "Ciphertext Modulus (Q)", "Rounding Bits"}
	hints := []string{
		"Power of 2 (128–4096). Larger = more secure & slower.",
		"Prime satisfying Q ≡ 1 (mod 2N). Default 65537.",
		"Bits discarded by rounding (noise source). Typical: 8–12.",
	}
	return renderParamForm("  Configure Ring-LWR Parameters", labels, hints, a.inputs, a.focusIdx)
}

func renderParamForm(title string, labels, hints []string, inputs []textinput.Model, focus int) string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(title) + "\n")
	b.WriteString(dimStyle.Render(strings.Repeat("─", 52)) + "\n\n")
	for i, label := range labels {
		if i == focus {
			b.WriteString(selectedStyle.Render("  ▶ " + label))
		} else {
			b.WriteString(labelStyle.Render("    " + label))
		}
		b.WriteString("\n")
		b.WriteString(hintStyle.Render("      " + hints[i]) + "\n")
		b.WriteString("    " + inputs[i].View() + "\n\n")
	}
	b.WriteString(dimStyle.Render("  Tab/↑↓  navigate   Enter  next/confirm   Esc  back"))
	return b.String()
}

func (a app) viewKeyName() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("  Key Name") + "\n\n")
	b.WriteString(labelStyle.Render("  Output name (without extension)") + "\n")
	b.WriteString(hintStyle.Render("  e.g. \"alice\" creates keys/alice.pub and keys/alice.key") + "\n\n")
	b.WriteString("  " + a.inputs[0].View() + "\n\n")
	scheme := "Module-LWE"
	if a.schemeID == SchemeIDRingLWR {
		scheme = "Ring-LWR"
	}
	b.WriteString(dimStyle.Render(fmt.Sprintf("  Scheme: %s   N=%d  Q=%d  k=%d",
		scheme, a.params.N, a.params.Q, a.params.ModuleRank)) + "\n\n")
	b.WriteString(dimStyle.Render("  Enter  generate   Esc  back"))
	return b.String()
}

func (a app) viewSealSelfForm() string {
	fields := []struct{ label, hint string }{
		{"Your Key Name", "Name of your keypair, e.g. alice — looks up keys/alice.pub"},
		{"Input File", "Filename in files/, e.g. document.pdf"},
		{"Output File", "Output filename in files/, e.g. document.pdf.pqseal"},
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render("  Seal Own File") + "\n")
	b.WriteString(dimStyle.Render(strings.Repeat("─", 52)) + "\n\n")
	b.WriteString(hintStyle.Render("  Encrypt a file with your own key for personal storage.") + "\n")
	b.WriteString(hintStyle.Render("  Use Decrypt File later to unseal it with your key pair.") + "\n\n")
	for i, f := range fields {
		if i == a.focusIdx {
			b.WriteString(selectedStyle.Render("  ▶ " + f.label))
		} else {
			b.WriteString(labelStyle.Render("    " + f.label))
		}
		b.WriteString("\n")
		b.WriteString(hintStyle.Render("      " + f.hint) + "\n")
		b.WriteString("    " + a.inputs[i].View() + "\n\n")
	}
	b.WriteString(dimStyle.Render("  Tab  next   Enter  confirm   Esc  back"))
	return b.String()
}

func (a app) viewEncryptForm() string {
	fields := []struct{ label, hint string }{
		{"Public Key (.pub)", "Recipient's public key filename in keys/, e.g. alice.pub"},
		{"Input File", "Filename in files/, e.g. secret.pdf"},
		{"Output File", "Output filename in files/, e.g. secret.pdf.pqseal"},
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render("  Encrypt File") + "\n")
	b.WriteString(dimStyle.Render(strings.Repeat("─", 52)) + "\n\n")
	for i, f := range fields {
		if i == a.focusIdx {
			b.WriteString(selectedStyle.Render("  ▶ " + f.label))
		} else {
			b.WriteString(labelStyle.Render("    " + f.label))
		}
		b.WriteString("\n")
		b.WriteString(hintStyle.Render("      " + f.hint) + "\n")
		b.WriteString("    " + a.inputs[i].View() + "\n\n")
	}
	b.WriteString(dimStyle.Render("  Tab  next   Enter  confirm   Esc  back"))
	return b.String()
}

func (a app) viewDecryptForm() string {
	fields := []struct{ label, hint string }{
		{"Public Key (.pub)", "Public key filename in keys/, e.g. alice.pub"},
		{"Secret Key (.key)", "Secret key filename in keys/, e.g. alice.key"},
		{"Input File (.pqseal)", "Sealed filename in files/, e.g. secret.pdf.pqseal"},
		{"Output File", "Output filename in files/, e.g. secret.pdf"},
	}
	var b strings.Builder
	b.WriteString(titleStyle.Render("  Decrypt File") + "\n")
	b.WriteString(dimStyle.Render(strings.Repeat("─", 52)) + "\n\n")
	for i, f := range fields {
		if i == a.focusIdx {
			b.WriteString(selectedStyle.Render("  ▶ " + f.label))
		} else {
			b.WriteString(labelStyle.Render("    " + f.label))
		}
		b.WriteString("\n")
		b.WriteString(hintStyle.Render("      " + f.hint) + "\n")
		b.WriteString("    " + a.inputs[i].View() + "\n\n")
	}
	b.WriteString(dimStyle.Render("  Tab  next   Enter  confirm   Esc  back"))
	return b.String()
}

func (a app) viewSpinner() string {
	var b strings.Builder
	b.WriteString("\n\n  ")
	b.WriteString(a.spin.View())
	b.WriteString("  ")
	switch a.action {
	case actKeygen:
		b.WriteString(accentStyle.Render("Generating keypair…"))
	case actSealSelf:
		b.WriteString(accentStyle.Render("Sealing file…"))
	case actEncrypt:
		b.WriteString(accentStyle.Render("Encrypting file…"))
	case actDecrypt:
		b.WriteString(accentStyle.Render("Decrypting file…"))
	}
	b.WriteString("\n\n  ")
	b.WriteString(dimStyle.Render("This may take a moment for large parameter sets."))
	return b.String()
}

func (a app) viewSuccess() string {
	var b strings.Builder
	b.WriteString(successStyle.Render("  Success") + "\n\n")
	for line := range strings.SplitSeq(a.result, "\n") {
		b.WriteString("  " + line + "\n")
	}
	b.WriteString("\n")
	b.WriteString(dimStyle.Render("  Enter / Esc  back to menu"))
	return b.String()
}

func (a app) viewError() string {
	var b strings.Builder
	b.WriteString(errorStyle.Render("  Error") + "\n\n")
	for line := range strings.SplitSeq(a.errMsg, "\n") {
		b.WriteString("  " + line + "\n")
	}
	b.WriteString("\n")
	b.WriteString(dimStyle.Render("  Enter / Esc  back to menu"))
	return b.String()
}

func (a app) viewAbout() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("  About pqseal") + "\n\n")

	lines := []struct{ label, text string }{
		{"What", "Post-quantum secure file encryption, like age but lattice-based."},
		{"How", "KEM (Key Encapsulation) + AES-256-GCM. The KEM uses an FO-transformed"},
		{"", "lattice scheme for IND-CCA security. Shared secret = H(ct); implicit"},
		{"", "rejection prevents chosen-ciphertext attacks."},
		{"Module-LWE", "Learning With Errors over modules. Security scales with rank k."},
		{"Ring-LWR", "Learning With Rounding over rings. Deterministic noise via rounding."},
		{"File format", "Magic header + JSON params + KEM ciphertext + AES-GCM payload."},
		{"Keys", "  keys/name.pub   encapsulation key (share freely)"},
		{"", "  keys/name.key   decapsulation key (keep secret)"},
		{"Files", "  Place files to encrypt in files/"},
		{"", "  Sealed files are written to files/ by convention"},
	}

	for _, l := range lines {
		if l.label != "" {
			b.WriteString("  " + keyStyle.Render(fmt.Sprintf("%-12s", l.label)) + " " + l.text + "\n")
		} else {
			b.WriteString("               " + l.text + "\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(dimStyle.Render("  Enter / Esc  back"))
	return b.String()
}

// input constructors
func newInput(placeholder, initial string, width int) textinput.Model {
	ti := textinput.New()
	ti.Placeholder = placeholder
	ti.SetValue(initial)
	ti.Width = width
	ti.PromptStyle = accentStyle
	ti.TextStyle = lipgloss.NewStyle().Foreground(white)
	return ti
}

func makeModuleLWEInputs(p Parameters) []textinput.Model {
	return []textinput.Model{
		newInput("256", fmt.Sprintf("%d", p.N), 12),
		newInput("65537", fmt.Sprintf("%d", p.Q), 12),
		newInput("256", fmt.Sprintf("%d", p.P), 12),
		newInput("0.5", fmt.Sprintf("%g", p.Sigma), 12),
		newInput("2", fmt.Sprintf("%d", p.ModuleRank), 6),
	}
}

func makeRingLWRInputs(p Parameters) []textinput.Model {
	return []textinput.Model{
		newInput("256", fmt.Sprintf("%d", p.N), 12),
		newInput("65537", fmt.Sprintf("%d", p.Q), 12),
		newInput("10", fmt.Sprintf("%d", p.RoundingBits), 6),
	}
}

func makeKeyNameInput() []textinput.Model {
	return []textinput.Model{newInput("alice", "", 32)}
}

func makeSealSelfInputs() []textinput.Model {
	return []textinput.Model{
		newInput("alice", "", 32),
		newInput("document.pdf", "", 48),
		newInput("document.pdf.pqseal", "", 48),
	}
}

func makeEncryptInputs() []textinput.Model {
	return []textinput.Model{
		newInput("alice.pub", "", 48),
		newInput("secret.pdf", "", 48),
		newInput("secret.pdf.pqseal", "", 48),
	}
}

func makeDecryptInputs() []textinput.Model {
	return []textinput.Model{
		newInput("alice.pub", "", 48),
		newInput("alice.key", "", 48),
		newInput("secret.pdf.pqseal", "", 48),
		newInput("secret.pdf", "", 48),
	}
}

// entry point 

func ensureWorkDirs() {
	os.MkdirAll("keys", 0755)
	os.MkdirAll("files", 0755)
}

// RunTUI starts the terminal UI.
func RunTUI() error {
	ensureWorkDirs()
	p := tea.NewProgram(initialModel(), tea.WithAltScreen())
	_, err := p.Run()
	return err
}
