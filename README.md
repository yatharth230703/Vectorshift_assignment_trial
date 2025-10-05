# Integrations Technical Assessment

This project demonstrates OAuth2 integrations with multiple services including HubSpot, Notion, and Airtable.

## Project Structure

```
├── backend/                 # FastAPI backend server
│   ├── integrations/       # Integration modules
│   │   ├── hubspot.py      # HubSpot OAuth2 integration
│   │   ├── notion.py       # Notion OAuth2 integration
│   │   └── airtable.py     # Airtable OAuth2 integration
│   ├── main.py             # FastAPI application
│   ├── redis_client.py     # Redis client for session storage
│   └── requirements.txt    # Python dependencies
├── frontend/               # React frontend application
│   ├── src/
│   │   ├── integrations/   # Integration components
│   │   └── App.js         # Main application component
│   └── package.json       # Node.js dependencies
└── README.md              # This file
```

## Features

- **HubSpot Integration**: OAuth2 authentication with contact data retrieval
- **Notion Integration**: OAuth2 authentication with page data retrieval  
- **Airtable Integration**: OAuth2 authentication with record data retrieval
- **Redis Session Storage**: Secure storage of OAuth2 tokens and state
- **React Frontend**: Modern UI for testing integrations

## Prerequisites

- Python 3.11+
- Node.js 16+
- Redis server
- OAuth2 app credentials for each service

## Setup Instructions

### 1. Backend Setup

```bash
# Navigate to backend directory
cd backend

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Create .env file (copy from .env.example)
cp .env.example .env
# Edit .env with your actual credentials

# Start Redis server (if not already running)
redis-server

# Start the backend server
python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

### 2. Frontend Setup

```bash
# Navigate to frontend directory
cd frontend

# Install dependencies
npm install

# Start the development server
npm start
```

### 3. Environment Configuration

Create a `.env` file in the backend directory with the following variables:

```env
# Redis Configuration
REDIS_HOST=localhost

# HubSpot Integration
HUBSPOT_CLIENT_ID=your_hubspot_client_id_here
HUBSPOT_CLIENT_SECRET=your_hubspot_client_secret_here

# Notion Integration
NOTION_CLIENT_ID=your_notion_client_id_here
NOTION_CLIENT_SECRET=your_notion_client_secret_here

# Airtable Integration
AIRTABLE_CLIENT_ID=your_airtable_client_id_here
AIRTABLE_CLIENT_SECRET=your_airtable_client_secret_here
AIRTABLE_REDIRECT_URI=http://localhost:8000/integrations/airtable/oauth2callback
```

## OAuth2 App Setup

### HubSpot
1. Go to [HubSpot Developer Portal](https://developers.hubspot.com/)
2. Create a new app
3. Configure OAuth2 settings:
   - Redirect URI: `http://localhost:8000/integrations/hubspot/oauth2callback`
   - Scopes: `crm.objects.contacts.read`, `crm.objects.contacts.write`, `oauth`

### Notion
1. Go to [Notion Developers](https://www.notion.so/my-integrations)
2. Create a new integration
3. Configure OAuth2 settings:
   - Redirect URI: `http://localhost:8000/integrations/notion/oauth2callback`

### Airtable
1. Go to [Airtable Developer Hub](https://airtable.com/create/tokens)
2. Create a new personal access token
3. Configure OAuth2 settings:
   - Redirect URI: `http://localhost:8000/integrations/airtable/oauth2callback`

## API Endpoints

### HubSpot
- `POST /integrations/hubspot/authorize` - Start OAuth2 flow
- `GET /integrations/hubspot/oauth2callback` - OAuth2 callback
- `POST /integrations/hubspot/credentials` - Get stored credentials
- `POST /integrations/hubspot/load` - Load HubSpot contacts

### Notion
- `POST /integrations/notion/authorize` - Start OAuth2 flow
- `GET /integrations/notion/oauth2callback` - OAuth2 callback
- `POST /integrations/notion/credentials` - Get stored credentials
- `POST /integrations/notion/load` - Load Notion pages

### Airtable
- `POST /integrations/airtable/authorize` - Start OAuth2 flow
- `GET /integrations/airtable/oauth2callback` - OAuth2 callback
- `POST /integrations/airtable/credentials` - Get stored credentials
- `POST /integrations/airtable/load` - Load Airtable records

## Usage

1. Start both backend and frontend servers
2. Open http://localhost:3000 in your browser
3. Select an integration type (HubSpot, Notion, or Airtable)
4. Click "Connect" to start the OAuth2 flow
5. Complete authentication in the popup window
6. Use "Load Data" to retrieve data from the connected service
7. Use "Clear Data" to clear the loaded data

## Technical Details

### State Management
- OAuth2 state parameters are encoded using base64 for reliable transmission
- State data includes user ID, organization ID, and a random token
- State is stored in Redis with expiration for security

### Token Storage
- OAuth2 tokens are stored in Redis with expiration
- Tokens are retrieved and validated before API calls
- Automatic token refresh is handled where supported

### Error Handling
- Comprehensive error logging for debugging
- Graceful handling of OAuth2 errors
- User-friendly error messages in the frontend

## Troubleshooting

### Common Issues

1. **"No module named uvicorn"**
   - Make sure you're in the virtual environment
   - Run `pip install -r requirements.txt`

2. **Redis connection errors**
   - Ensure Redis server is running
   - Check REDIS_HOST in .env file

3. **OAuth2 callback errors**
   - Verify redirect URIs match exactly in OAuth2 app settings
   - Check that all environment variables are set correctly

4. **CORS errors**
   - Backend is configured for http://localhost:3000
   - Ensure frontend is running on the correct port

## Development

### Adding New Integrations

1. Create a new file in `backend/integrations/`
2. Implement OAuth2 flow with state management
3. Add API endpoints in `main.py`
4. Create frontend component in `frontend/src/integrations/`
5. Update this README with new integration details

### Code Style

- Follow PEP 8 for Python code
- Use async/await for all I/O operations
- Include comprehensive error handling
- Add debug logging for troubleshooting
