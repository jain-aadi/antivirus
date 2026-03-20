package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jain-aadi/antivirus/scanner"
)

func main() {
	banner()

	scanCmd := flag.NewFlagSet("scan", flag.ExitOnError)
	scanFile := scanCmd.String("file", "", "Path to the file to scan")
	scanDir := scanCmd.String("dir", "", "Path to the directory to scan")
	scanDb := scanCmd.String("db", loadDb(), "Path to the signature database")

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: antivirus scan --file <file_path> OR antivirus scan --dir <directory_path>")
		os.Exit(1)
	}

	switch os.Args[1] {

	case "scan":
		scanCmd.Parse(os.Args[2:])

		if *scanFile == "" && *scanDir == "" {
			fmt.Fprintln(os.Stderr, "Please specify either --file or --dir")
			os.Exit(1)
		}

		signatureDB, err := scanner.LoadSignatures(*scanDb)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading signature database: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("[*] Loaded signature database with", signatureDB.Size(), "signatures")

		var start = time.Now()
		var results []scanner.ScanResult

		if *scanFile != "" {
			fmt.Println("[*] Scanning file:", *scanFile)
			results = append(results, scanner.ScanFile(*scanFile, signatureDB))
		} else if *scanDir != "" {
			fmt.Println("[*] Scanning directory:", *scanDir)
			results = scanner.ScanDirectory(*scanDir, signatureDB)
		}

		for _, result := range results {
			printResult(result)
		}

		printSummary(results, time.Since(start))

	default:
		fmt.Fprintln(os.Stderr, "Unknown command:", os.Args[1])
		fmt.Fprintln(os.Stderr, "Usage: antivirus scan --file <file_path> OR antivirus scan --dir <directory_path>")
		os.Exit(1)
	}
}

func banner() {
	fmt.Println(strings.Repeat("=", 50))
	fmt.Println("Simple Antivirus Scanner")
	fmt.Println("Author: Aaditya Jain")
	fmt.Println("Version: 1.0")
	fmt.Println(strings.Repeat("=", 50))
	fmt.Println()
}

func loadDb() string {
	exe, err := os.Executable()
	if err != nil {
		return filepath.Join("signatures", "signatures.txt")
	}

	return filepath.Join(filepath.Dir(exe), "signatures", "signatures.txt")
}

func printResult(result scanner.ScanResult) {
	if result.Error != nil {
		fmt.Printf("[ERROR]		 %s: %v\n", result.FilePath, result.Error)
	}

	if result.FileStatus {
		fmt.Println("[MALICIOUS]	", result.FilePath)
		fmt.Println("  Threat Name: ", result.MatchThreat)
		fmt.Println("  Matched Hash:", result.MatchHash)
		fmt.Printf("  Scan Time:   %.2f seconds\n", result.ScanTime.Seconds())
	}

	if !result.FileStatus && result.Error == nil {
		fmt.Printf("[CLEAN]		 %s (Scan Time: %.2f seconds)\n", result.FilePath, result.ScanTime.Seconds())
	}
}

func printSummary(results []scanner.ScanResult, totalTime time.Duration) {
	total, detected, errors := 0, 0, 0
	for _, result := range results {
		total++
		if result.FileStatus {
			detected++
		}
		if result.Error != nil {
			errors++
		}
	}

	fmt.Println()
	fmt.Println(strings.Repeat("=", 50))
	fmt.Printf("Scan Summary:\n")
	fmt.Printf("Total Files Scanned: %d\n", total)
	fmt.Printf("Malicious Files Detected: %d\n", detected)
	fmt.Printf("Errors Encountered: %d\n", errors)
	fmt.Printf("Total Scan Time: %.2f seconds\n", totalTime.Seconds())

	if detected > 0 {
		fmt.Println("Please take appropriate action to remove the detected threats.")
	} else {
		fmt.Println("No threats detected. Your files are clean!")
	}

	fmt.Println(strings.Repeat("=", 50))
}
