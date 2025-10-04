// hubspot.js

import { useState, useEffect } from 'react';
import {
    Box,
    Button,
    CircularProgress
} from '@mui/material';
import axios from 'axios';

export const HubspotIntegration = ({ user, org, integrationParams, setIntegrationParams }) => {
    const [isConnected, setIsConnected] = useState(false);
    const [isConnecting, setIsConnecting] = useState(false);

    // Open HubSpot OAuth in a new popup window
    const handleConnectClick = async () => {
        try {
            console.log('[HubSpot] Starting connection process - user:', user, 'org:', org);
            setIsConnecting(true);
            const formData = new FormData();
            formData.append('user_id', user);
            formData.append('org_id', org);

            console.log('[HubSpot] Making authorize request to backend');
            const response = await axios.post(`http://localhost:8000/integrations/hubspot/authorize`, formData);
            const authURL = response?.data;
            console.log('[HubSpot] Received auth URL:', authURL);

            const newWindow = window.open(authURL, 'Hubspot Authorization', 'width=600, height=600');

            // Poll until window is closed
            const pollTimer = window.setInterval(() => {
                if (newWindow?.closed !== false) {
                    console.log('[HubSpot] OAuth popup window closed');
                    window.clearInterval(pollTimer);
                    handleWindowClosed();
                }
            }, 200);
        } catch (e) {
            console.error('[HubSpot] Connection failed:', e?.response?.data?.detail || e);
            setIsConnecting(false);
            alert(e?.response?.data?.detail || "Hubspot connection failed");
        }
    };

    // After OAuth popup closes → fetch stored credentials
    const handleWindowClosed = async () => {
        try {
            console.log('[HubSpot] Fetching credentials after OAuth completion - user:', user, 'org:', org);
            const formData = new FormData();
            formData.append('user_id', user);
            formData.append('org_id', org);

            const response = await axios.post(`http://localhost:8000/integrations/hubspot/credentials`, formData);
            const credentials = response.data;
            console.log('[HubSpot] Received credentials:', credentials);

            if (credentials) {
                setIsConnecting(false);
                setIsConnected(true);
                console.log("[HubspotIntegration] Setting integrationParams with type:", 'hubspot', "credentials:", credentials);
                setIntegrationParams(prev => ({ ...prev, credentials: credentials, type: 'hubspot' }));
            }
            setIsConnecting(false);
        } catch (e) {
            console.error('[HubSpot] Failed to fetch credentials:', e?.response?.data?.detail || e);
            setIsConnecting(false);
            alert(e?.response?.data?.detail || "Could not fetch Hubspot credentials");
        }
    };

    useEffect(() => {
        setIsConnected(integrationParams?.credentials ? true : false);
    }, []);

    console.log("[HubspotIntegration] isConnected:", isConnected, "integrationParams:", integrationParams);

    return (
        <>
            <Box sx={{ mt: 2 }}>
                Parameters
                <Box display='flex' alignItems='center' justifyContent='center' sx={{ mt: 2 }}>
                    <Button
                        variant='contained'
                        onClick={isConnected ? () => {} : handleConnectClick}
                        color={isConnected ? 'success' : 'primary'}
                        disabled={isConnecting}
                        style={{
                            pointerEvents: isConnected ? 'none' : 'auto',
                            cursor: isConnected ? 'default' : 'pointer',
                            opacity: isConnected ? 1 : undefined
                        }}
                    >
                        {isConnected ? 'Hubspot Connected' : isConnecting ? <CircularProgress size={20} /> : 'Connect to Hubspot'}
                    </Button>
                </Box>
            </Box>
        </>
    );
};