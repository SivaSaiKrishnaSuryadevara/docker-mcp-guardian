# Renders docs/demo/demo.gif with VHS (https://github.com/charmbracelet/vhs).
# Before running: start the two demo containers and point DOCKER_HOST at your socket:
#   docker run -d --name web-api -e API_KEY=sk-live-4f9a2c -e LOG_LEVEL=info nginx:alpine
#   docker run -d --name db-main -e POSTGRES_PASSWORD=hunter2 nginx:alpine
# Then, from the repo root with the venv active: vhs docs/demo/demo.tape

Output docs/demo/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1100
Set Height 420
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 40ms

Hide
Type "export PS1='$ ' && clear"
Enter
Show

Type "# an agent calls docker-mcp-guardian over MCP"
Sleep 600ms
Enter
Type "python docs/demo/demo.py"
Sleep 400ms
Enter
Sleep 9s
