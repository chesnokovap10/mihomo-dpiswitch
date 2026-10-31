package hosts

// Only the test build can redirect hosts; production always uses the OS file.
func SetFileForTest(path string) func() {
	old := hostsFilePath
	hostsFilePath = path
	return func() { hostsFilePath = old }
}
