================================================================================
                        MULTI-ROOM CHAT APPLICATION
                            User Guide & Commands
================================================================================

TABLE OF CONTENTS
------------------------------------------------------------------------------------------
1. Overview
2. Getting Started
3. Available Commands
4. Usage Examples
5. Network Statistics
6. Additional Network Tools
7. Troubleshooting


1. OVERVIEW
------------------------------------------------------------------------------------------
This is a TCP-based multi-room chat server application with network statistics
tracking. Multiple clients can connect simultaneously, join different chat
rooms, send public messages, private messages, and view connection statistics.


2. GETTING STARTED
------------------------------------------------------------------------------------------

STEP 1: Start the Server
------------------------------------------------------------------------------------------
Open a terminal and run:

    python "Client_Server Chat app/server.py"

Optional server arguments:
    --host HOST     Server IP address (default: 0.0.0.0)
    --port PORT     Server port number (default: 5000)

Example:
    python "Client_Server Chat app/server.py" --host 0.0.0.0 --port 5000

The server will display:
    "Chat server listening on 0.0.0.0:5000"


STEP 2: Connect Clients
------------------------------------------------------------------------------------------
Open separate terminals for each client and run:

    python "Client_Server Chat app/client.py"

Optional client arguments:
    --host HOST         Server IP to connect to (default: 127.0.0.1)
    --port PORT         Server port (default: 5000)
    --username NAME     Your username (default: prompts you)
    -u NAME             Short form for --username

Examples:
    python "Client_Server Chat app/client.py" -u Alice
    python "Client_Server Chat app/client.py" --host 192.168.1.100 --port 5000 -u Bob


3. AVAILABLE COMMANDS
------------------------------------------------------------------------------------------

/help
    Description: Display list of available commands
    Usage: /help
    Example: /help

/join ROOM
    Description: Join or create a chat room
    Usage: /join ROOM_NAME
    Example: /join gaming
    Note: Default room is "lobby"

/list
    Description: List all users currently in your room
    Usage: /list
    Example: /list

/w USER MESSAGE
    Description: Send a private message (whisper) to a specific user
    Usage: /w USERNAME your message here
    Example: /w Alice Hey, how are you?
    Note: Only the specified user will see this message

/stats
    Description: View your connection statistics including:
                 - Connection duration
                 - Bytes sent/received
                 - Total messages sent/received
                 - User chat messages sent/received
    Usage: /stats
    Example: /stats

/quit
    Description: Disconnect from the server
    Usage: /quit
    Example: /quit


SENDING REGULAR MESSAGES
------------------------------------------------------------------------------------------
To send a message to everyone in your current room, simply type your message
and press Enter (without any / command prefix).

Example:
    Hello everyone!


4. USAGE EXAMPLES
------------------------------------------------------------------------------------------

Example Session 1: Basic Chat
------------------------------------------------------------------------------------------
Terminal 1 (Server):
    $ python "Client_Server Chat app/server.py"
    Chat server listening on 0.0.0.0:5000

Terminal 2 (Client - Alice):
    $ python "Client_Server Chat app/client.py" -u Alice
    Welcome, Alice! Type /help for commands.
    > Hello everyone!
    [Alice] Hello everyone!
    > /join gaming
    Joined room gaming
    > Anyone here?
    [Alice] Anyone here?

Terminal 3 (Client - Bob):
    $ python "Client_Server Chat app/client.py" -u Bob
    Welcome, Bob! Type /help for commands.
    > /join gaming
    Joined room gaming
    > Hi Alice!
    [Bob] Hi Alice!


Example Session 2: Private Messages
------------------------------------------------------------------------------------------
    Alice> /w Bob This is a private message
    
    Bob sees:
    [whisper from Alice] This is a private message


Example Session 3: Multiple Rooms
------------------------------------------------------------------------------------------
    Alice> /join gaming
    Joined room gaming
    Alice> Hello gamers!
    [Alice] Hello gamers!
    
    Bob> /join study
    Joined room study
    Bob> Anyone studying?
    [Bob] Anyone studying?
    
    (Alice won't see Bob's message because they're in different rooms)


Example Session 4: Checking Statistics
------------------------------------------------------------------------------------------
    Alice> /stats
    ========================================
    YOUR CONNECTION STATISTICS
    ========================================
    Connected for: 5.23 minutes
    Total Bytes Sent: 1,245 (1.22 KB)
    Total Bytes Received: 3,678 (3.59 KB)
    Total Messages Sent: 42
    Total Messages Received: 38
    User Chat Messages Sent: 15
    User Chat Messages Received: 12
    ========================================


5. NETWORK STATISTICS
------------------------------------------------------------------------------------------

SERVER STATISTICS
-----------------
The server automatically prints statistics every 60 seconds showing:
- Server uptime
- Total bytes sent/received
- Chat messages sent/received
- Throughput rates (bytes/sec)
- Message rates (msg/sec)

The server also prints final statistics when shutting down, including
per-client statistics for each connected user.


CLIENT STATISTICS
------------------------------------------------------------------------------------------
Each client can view their own statistics using the /stats command.
Statistics tracked include:
- Connection duration
- Total bytes sent/received
- Total messages (including commands)
- User chat messages (excludes commands)


6. ADDITIONAL NETWORK TOOLS
------------------------------------------------------------------------------------------

Your workspace also includes basic TCP/UDP networking examples:

UDP Echo Server/Client:
    Server: python "Network/TCP and UDP/UDPserver.py"
    Client: python "Network/TCP and UDP/UDPClient.py"
    (Converts input to uppercase)

TCP Echo Server/Client:
    Server: python "Network/TCP and UDP/TCPserver.py"
    Client: python "Network/TCP and UDP/TCPClient.py"
    (Converts input to uppercase)

ICMP Ping Tool:
    python "Network/ping.py"
    (Sends ICMP echo requests to 8.8.8.8)
    Note: May require administrator/root privileges


7. TROUBLESHOOTING
------------------------------------------------------------------------------------------

Problem: "Connection refused" error
Solution: Make sure the server is running before connecting clients

Problem: "Address already in use" error
Solution: Wait a few seconds for the port to be released, or use a different
          port with --port argument

Problem: Username already taken
Solution: The server will automatically append numbers to duplicate usernames
          (e.g., Alice, Alice2, Alice3)

Problem: Messages not appearing
Solution: Make sure you're in the same room as the user you want to chat with.
          Use /list to see who's in your current room.

Problem: Can't see your own messages
Solution: This is normal. Your messages are echoed back to you with your
          username prefix [YourName] to confirm they were sent.

Problem: Ping tool not working
Solution: ICMP tools often require administrator/root privileges:
          Windows: Run terminal as Administrator
          Linux/Mac: Use sudo

Problem: Server statistics not updating
Solution: Statistics print every 60 seconds. For immediate stats, use Ctrl+C
          to gracefully shutdown the server and see final statistics.


SUPPORT
------------------------------------------------------------------------------------------
For issues or questions, check your terminal output for error messages.
The server logs all connections, disconnections, and room changes.


TIPS
------------------------------------------------------------------------------------------
- Use meaningful room names for better organization
- Check /list before sending messages to see who's in your room
- Use /stats periodically to monitor your connection
- Private messages (/w) work across all rooms
- Commands are case-insensitive (/HELP works the same as /help)
- You can connect multiple clients from the same computer using different
  terminals


================================================================================
                              END OF USER GUIDE
================================================================================
